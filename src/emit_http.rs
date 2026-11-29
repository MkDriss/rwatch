//! Destination HTTP : poste chaque alerte vers un endpoint configurable.
//!
//! Vit dans le fil d'émission (voir [`crate::emit`]), donc elle a le DROIT de
//! bloquer : un POST lent ou en échec n'affecte jamais la capture, il ralentit
//! seulement le vidage de la file.
//!
//! # Authentification
//!
//! Chaque requête porte un en-tête `Authorization: Bearer <jeton>`. Le jeton
//! est lu au démarrage depuis un FICHIER à accès restreint (jamais dans la
//! config versionnée, jamais dans l'environnement, jamais affiché). Sans
//! jeton valide, rwatch refuse de démarrer (voir `config`).
//!
//! # Tentatives (back-off)
//!
//! Un POST peut échouer (dashboard injoignable, 5xx). On réessaie, en espaçant
//! les tentatives (1 s, 2 s, 4 s…, plafonné), puis on ABANDONNE l'alerte au
//! bout de `max_retries` : mieux vaut perdre une alerte que bloquer toute la
//! file derrière elle. Le consommateur tolère les doublons (contrat), donc
//! réessayer est sûr. Un 4xx (sauf 429) n'est pas réessayé : une requête
//! refusée le restera (mauvais jeton, corps invalide).

use std::time::Duration;

use ureq::Agent;

use crate::alert::Alert;
use crate::emit::Sink;

/// Réglages de la destination HTTP.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub endpoint: String,
    /// Jeton déjà lu depuis son fichier (jamais le chemin ni le contenu brut
    /// au-delà d'ici).
    pub token: String,
    pub max_retries: u32,
    /// Délai de base du back-off ; doublé à chaque tentative, plafonné.
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// Délai maximal d'un POST (connexion + échange).
    pub timeout: Duration,
}

/// Destination qui poste les alertes en HTTP.
pub struct HttpSink {
    agent: Agent,
    config: HttpConfig,
    bearer: String,
}

impl HttpSink {
    pub fn new(config: HttpConfig) -> Self {
        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(config.timeout))
            .build()
            .into();
        let bearer = format!("Bearer {}", config.token);
        HttpSink {
            agent,
            config,
            bearer,
        }
    }

    /// Un seul POST. `Ok(())` sur 2xx ; `Err((réessayable, message))` sinon.
    fn post_once(&self, body: &str) -> Result<(), (bool, String)> {
        match self
            .agent
            .post(&self.config.endpoint)
            .header("Authorization", &self.bearer)
            .header("Content-Type", "application/json")
            .send(body)
        {
            Ok(_) => Ok(()),
            // 4xx/5xx : ureq les rend en StatusCode. On réessaie les 5xx et
            // 429 (surcharge temporaire), pas les autres 4xx (refus définitif).
            Err(ureq::Error::StatusCode(code)) => {
                let retryable = code >= 500 || code == 429;
                Err((retryable, format!("HTTP {code}")))
            }
            // Réseau, timeout… : réessayables.
            Err(e) => Err((true, e.to_string())),
        }
    }
}

impl Sink for HttpSink {
    fn name(&self) -> String {
        format!("http {}", self.config.endpoint)
    }

    fn emit(&mut self, alert: &Alert) -> std::io::Result<()> {
        // Sérialisé une seule fois, réutilisé à chaque tentative.
        let body = serde_json::to_string(alert)?;
        let mut delay = self.config.backoff_base;

        for tentative in 0..=self.config.max_retries {
            match self.post_once(&body) {
                Ok(()) => return Ok(()),
                Err((false, why)) => {
                    // Refus définitif : inutile de réessayer.
                    return Err(std::io::Error::other(format!(
                        "alerte refusée ({why}), non réessayée"
                    )));
                }
                Err((true, why)) => {
                    if tentative == self.config.max_retries {
                        return Err(std::io::Error::other(format!(
                            "alerte abandonnée après {} tentative(s) : {why}",
                            self.config.max_retries + 1
                        )));
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(self.config.backoff_max);
                }
            }
        }
        unreachable!("la boucle retourne toujours au dernier tour")
    }
}

// ===========================================================================
// Tests : serveur HTTP de test minimal, dans le fil de test
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{Severity, Timestamp};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn alerte() -> Alert {
        Alert {
            timestamp: Timestamp(Duration::from_secs(1)),
            kind: "test",
            severity: Severity::High,
            source_ip: None,
            source_mac: None,
            target: None,
            details: "x".to_string(),
            rule_id: "TEST",
        }
    }

    fn config(endpoint: String, token: &str, max_retries: u32) -> HttpConfig {
        HttpConfig {
            endpoint,
            token: token.to_string(),
            max_retries,
            backoff_base: Duration::from_millis(1),
            backoff_max: Duration::from_millis(5),
            timeout: Duration::from_secs(2),
        }
    }

    /// Lit une requête HTTP (ligne de statut + en-têtes + corps selon
    /// Content-Length), et renvoie (en-têtes bruts, corps).
    fn lire_requete(stream: &mut std::net::TcpStream) -> (String, String) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut tete = String::new();
        let mut len = 0;
        loop {
            let mut ligne = String::new();
            reader.read_line(&mut ligne).unwrap();
            if ligne == "\r\n" || ligne.is_empty() {
                break;
            }
            if let Some(v) = ligne.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
            tete.push_str(&ligne);
        }
        let mut corps = vec![0u8; len];
        reader.read_exact(&mut corps).unwrap();
        (tete, String::from_utf8(corps).unwrap())
    }

    fn repondre(stream: &mut std::net::TcpStream, code: u16, texte: &str) {
        write!(
            stream,
            "HTTP/1.1 {code} {texte}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn un_post_reussi_porte_le_jeton_et_le_json() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let recu = Arc::new(std::sync::Mutex::new(None));
        let recu2 = recu.clone();
        let serveur = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (tete, corps) = lire_requete(&mut s);
            repondre(&mut s, 200, "OK");
            *recu2.lock().unwrap() = Some((tete, corps));
        });

        let mut sink = HttpSink::new(config(format!("http://{addr}/alerts"), "secret-123", 3));
        sink.emit(&alerte()).unwrap();
        serveur.join().unwrap();

        let (tete, corps) = recu.lock().unwrap().take().unwrap();
        // Les noms d'en-têtes HTTP sont insensibles à la casse ; ureq les
        // normalise en minuscules.
        let tete_min = tete.to_ascii_lowercase();
        assert!(
            tete_min.contains("authorization: bearer secret-123"),
            "jeton absent : {tete}"
        );
        assert!(
            tete_min.contains("content-type: application/json"),
            "{tete}"
        );
        // Le corps est bien l'alerte JSON.
        let v: serde_json::Value = serde_json::from_str(&corps).unwrap();
        assert_eq!(v["rule_id"], "TEST");
    }

    #[test]
    fn un_5xx_est_reessaye_puis_reussit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let hits2 = hits.clone();
        let serveur = std::thread::spawn(move || {
            // Deux premiers essais : 503 ; le troisième : 200.
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let _ = lire_requete(&mut s);
                let n = hits2.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    repondre(&mut s, 503, "Service Unavailable");
                } else {
                    repondre(&mut s, 200, "OK");
                }
            }
        });

        let mut sink = HttpSink::new(config(format!("http://{addr}/alerts"), "t", 3));
        sink.emit(&alerte()).unwrap(); // doit finir par réussir
        serveur.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn un_401_n_est_pas_reessaye() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let hits2 = hits.clone();
        let serveur = std::thread::spawn(move || {
            // Un seul accept : on vérifie qu'il n'y a pas de seconde tentative.
            let (mut s, _) = listener.accept().unwrap();
            let _ = lire_requete(&mut s);
            hits2.fetch_add(1, Ordering::SeqCst);
            repondre(&mut s, 401, "Unauthorized");
        });

        let mut sink = HttpSink::new(config(format!("http://{addr}/alerts"), "mauvais", 3));
        let err = sink.emit(&alerte()).unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
        serveur.join().unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "un 401 ne doit pas être réessayé"
        );
    }

    #[test]
    fn un_endpoint_injoignable_est_abandonne_apres_les_tentatives() {
        // Port fermé : connexion refusée, réessayée puis abandonnée.
        let mut sink = HttpSink::new(config(
            "http://127.0.0.1:1/alerts".to_string(), // port 1 : rien n'écoute
            "t",
            2,
        ));
        let err = sink.emit(&alerte()).unwrap_err();
        assert!(err.to_string().contains("abandonnée"), "{err}");
    }
}

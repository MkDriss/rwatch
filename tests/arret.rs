//! Vérifie que la boucle de capture s'arrête quand le drapeau d'arrêt est levé,
//! même s'il reste des trames à lire (cas du signal SIGTERM/SIGINT).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{ATTAQUANT, PASSERELLE};
use rwatch::capture::{self, CaptureError};

#[test]
fn le_drapeau_leve_arrete_la_lecture() {
    // Un pcap de 10 trames.
    let frames: Vec<_> = (0..10)
        .map(|i| {
            (
                Duration::from_secs(i),
                common::syn(ATTAQUANT, PASSERELLE, 1000 + i as u16),
            )
        })
        .collect();
    let path = std::env::temp_dir().join(format!("rwatch-arret-{}.pcap", std::process::id()));
    common::write_pcap(&path, &frames).unwrap();
    let cap = rnifler::capture::open_offline(&path, "").unwrap();

    // Le drapeau est levé après la 3e trame : la lecture doit s'arrêter là.
    let stop = Arc::new(AtomicBool::new(false));
    let mut lues = 0u64;
    let seen = capture::for_each_frame(cap, 0, &stop, |_, _| -> Result<(), CaptureError> {
        lues += 1;
        if lues == 3 {
            stop.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
    .unwrap();
    std::fs::remove_file(&path).ok();

    // On a lu 3 trames puis la boucle s'est arrêtée (pas les 10).
    assert_eq!(seen, 3);
    assert_eq!(lues, 3);
}

#[test]
fn drapeau_deja_leve_ne_lit_rien() {
    let path = std::env::temp_dir().join(format!("rwatch-arret2-{}.pcap", std::process::id()));
    common::write_pcap(
        &path,
        &[(
            Duration::from_secs(1),
            common::syn(ATTAQUANT, PASSERELLE, 22),
        )],
    )
    .unwrap();
    let cap = rnifler::capture::open_offline(&path, "").unwrap();

    let stop = Arc::new(AtomicBool::new(true)); // déjà levé
    let seen = capture::for_each_frame(cap, 0, &stop, |_, _| -> Result<(), CaptureError> {
        panic!("aucune trame ne devrait être lue");
    })
    .unwrap();
    std::fs::remove_file(&path).ok();
    assert_eq!(seen, 0);
}

use loom::sync::Arc;
use loom::thread;

use super::ring::{DATA, HEAD, Ring, TAIL};
use super::{AtomicU32, Ordering};

/// Eight data words, with both counters set just before the end of the data
/// so the messages below wrap around it.
fn memory() -> Arc<Vec<AtomicU32>> {
    let words: Vec<AtomicU32> = (0..DATA + 8).map(|_| AtomicU32::new(0)).collect();
    words[HEAD].store(6, Ordering::Relaxed);
    words[TAIL].store(6, Ordering::Relaxed);
    Arc::new(words)
}

fn ring(words: &[AtomicU32]) -> Ring<'_> {
    let ring = Ring::new(words).expect("eight data words make a ring");
    assert_eq!(ring.capacity(), 28);
    ring
}

/// Five bytes, two data words plus the length: tag, then a check byte.
fn message(producer: u8, count: u8) -> [u8; 5] {
    [producer, count, producer ^ count, !producer, count.wrapping_mul(7)]
}

/// The consumer runs on a thread of its own: Loom then explores the producers
/// running before, during and after it, which it does not for loads the main
/// thread makes before joining.
fn consumer(words: &Arc<Vec<AtomicU32>>) -> thread::JoinHandle<Option<[u8; 5]>> {
    let words = Arc::clone(words);
    thread::spawn(move || pop(&ring(&words)))
}

fn pop(ring: &Ring<'_>) -> Option<[u8; 5]> {
    let mut out = [0; 8];
    let length = ring.pop(&mut out)?;
    assert_eq!(length, 5, "a message came out with another length");
    let got: [u8; 5] = out[..5].try_into().expect("five bytes");
    assert_eq!(got, message(got[0], got[1]), "a message came out torn");
    Some(got)
}

/// Two producers race for the lock while the consumer drains: every message a
/// push accepted comes out once and intact, and a push that lost the race
/// fails at once instead of waiting.
#[test]
fn racing_producers_lose_nothing_and_never_tear_a_message() {
    loom::model(|| {
        let words = memory();
        let producers: Vec<_> = (0..2_u8)
            .map(|producer| {
                let words = Arc::clone(&words);
                thread::spawn(move || ring(&words).push(&message(producer, 0)))
            })
            .collect();
        let early = consumer(&words);
        let sent: Vec<bool> = producers
            .into_iter()
            .map(|producer| producer.join().expect("producer"))
            .collect();
        let mut seen: Vec<[u8; 5]> = early.join().expect("consumer").into_iter().collect();
        while let Some(got) = pop(&ring(&words)) {
            seen.push(got);
        }
        seen.sort_unstable();
        let expected: Vec<[u8; 5]> = (0..2_u8)
            .filter(|&producer| sent[usize::from(producer)])
            .map(|producer| message(producer, 0))
            .collect();
        assert_eq!(seen, expected);
        assert!(sent.iter().any(|&sent| sent), "both pushes failed");
    });
}

/// One producer fills the ring while the consumer frees space concurrently: a
/// push only reuses words the consumer has finished reading, so messages come
/// out in order and intact across the wrap.
#[test]
fn a_producer_reuses_only_words_the_consumer_has_read() {
    loom::model(|| {
        let words = memory();
        let producer = {
            let words = Arc::clone(&words);
            thread::spawn(move || {
                let ring = ring(&words);
                (0..3_u8)
                    .map(|count| ring.push(&message(0, count)))
                    .collect::<Vec<_>>()
            })
        };
        let early = consumer(&words);
        let sent = producer.join().expect("producer");
        assert!(sent[0] && sent[1], "an empty ring refused a push");
        let mut seen: Vec<[u8; 5]> = early.join().expect("consumer").into_iter().collect();
        while let Some(got) = pop(&ring(&words)) {
            seen.push(got);
        }
        let expected: Vec<[u8; 5]> = (0..3_u8)
            .filter(|&count| sent[usize::from(count)])
            .map(|count| message(0, count))
            .collect();
        assert_eq!(seen, expected);
    });
}

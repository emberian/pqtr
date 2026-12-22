//! Shared pieces of the benchmark targets: a CPU-time measurement for
//! Criterion and deterministic input generators.
//!
//! Wall-clock time on a shared machine counts the time a benchmark spends
//! descheduled. [`CpuTime`] reads the process CPU clock instead, so a sample
//! is the time the code actually ran. It still moves with cache pressure and
//! with the core the scheduler picks, so compare figures from one run.

#![allow(unsafe_code)] // clocks and thread placement, by the operating system's calls

use criterion::Criterion;
use criterion::measurement::{Measurement, ValueFormatter, WallTime};
use std::time::Duration;

fn process_cpu_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec and the clock id is a constant.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "process CPU clock");
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// CPU time of the whole process (all threads), in nanoseconds.
pub struct CpuTime;

impl Measurement for CpuTime {
    type Intermediate = u64;
    type Value = Duration;

    fn start(&self) -> u64 {
        process_cpu_ns()
    }
    fn end(&self, start: u64) -> Duration {
        Duration::from_nanos(process_cpu_ns().saturating_sub(start))
    }
    fn add(&self, a: &Duration, b: &Duration) -> Duration {
        *a + *b
    }
    fn zero(&self) -> Duration {
        Duration::ZERO
    }
    fn to_f64(&self, v: &Duration) -> f64 {
        v.as_nanos() as f64
    }
    fn formatter(&self) -> &dyn ValueFormatter {
        WallTime.formatter()
    }
}

/// Ask for the performance cores where the platform has two kinds.
pub fn prefer_fast_cores() {
    #[cfg(target_os = "macos")]
    // SAFETY: sets the scheduling class of the calling thread only.
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0);
    }
}

/// Criterion configured for CPU time: 20 samples, 0.5 s warm-up, 2 s target.
/// `PQTR_BENCH_SECS` overrides the target.
pub fn criterion() -> Criterion<CpuTime> {
    prefer_fast_cores();
    let secs = std::env::var("PQTR_BENCH_SECS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(2.0);
    Criterion::default()
        .with_measurement(CpuTime)
        .sample_size(20)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs_f64(secs))
        .configure_from_args()
}

/// CPU seconds one call of `f` takes, for operations too slow to sample.
pub fn cpu_secs<R>(f: impl FnOnce() -> R) -> (R, f64) {
    let start = process_cpu_ns();
    let out = f();
    (out, (process_cpu_ns() - start) as f64 * 1e-9)
}

/// SplitMix64: fixed public inputs for benchmarks and equivalence tests.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, bound: u64) -> u64 {
        ((self.next_u64() as u128 * bound as u128) >> 64) as u64
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

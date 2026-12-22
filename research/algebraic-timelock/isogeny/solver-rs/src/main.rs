#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(dead_code)]
#![allow(clippy::all)]
// The vendored field code uses x86-64 carry and multiply intrinsics; nothing else is unsafe.
#![deny(unsafe_code)]

mod solver_gen;
// Vendored: kept as upstream wrote it (two of its intrinsics no longer need `unsafe`).
#[allow(unsafe_code, unused_unsafe)]
#[rustfmt::skip]
mod theta_rs;

/// The solver over GF(p^2), p = 3*2^324 - 1.
pub mod plain {
    pub mod ec {
        pub type Fq = crate::theta_rs::fields::Fp326Ext::Fp2;
        crate::theta_rs::eccore::define_ec_core! {}
    }
    pub mod theta {
        pub use super::ec::{CouplePoint, Curve, EllipticProduct, Fq, Point, PointX};
        crate::theta_rs::theta::define_theta_structure! {}
    }
    pub mod hooks {
        use std::cell::RefCell;
        use std::time::Instant;
        thread_local! {
            pub static MARKS: RefCell<Vec<(&'static str, Instant)>> = const { RefCell::new(Vec::new()) };
        }
        pub fn stage_mark(label: &'static str) {
            MARKS.with(|m| m.borrow_mut().push((label, Instant::now())));
        }
        #[inline(always)]
        pub fn depth_floor(_x: &mut super::ec::Fq) {}
    }
    pub mod solver {
        pub use super::ec::{CouplePoint, Curve, EllipticProduct, Fq, Point, PointX};
        pub use super::hooks::{depth_floor, stage_mark};
        pub use super::theta::product_isogeny_sqrt;
        crate::solver_gen::define_solver! {}
    }
}

mod counted;

/// The same solver over the instrumented field.
pub mod cnt {
    pub mod ec {
        pub type Fq = crate::counted::CFq;
        crate::theta_rs::eccore::define_ec_core! {}
    }
    pub mod theta {
        pub use super::ec::{CouplePoint, Curve, EllipticProduct, Fq, Point, PointX};
        crate::theta_rs::theta::define_theta_structure! {}
    }
    pub mod hooks {
        use crate::counted::{counts, Counts};
        use std::cell::RefCell;
        thread_local! {
            pub static MARKS: RefCell<Vec<(&'static str, Counts)>> = const { RefCell::new(Vec::new()) };
        }
        pub fn stage_mark(label: &'static str) {
            MARKS.with(|m| m.borrow_mut().push((label, counts())));
        }
        pub use crate::counted::depth_floor;
    }
    pub mod solver {
        pub use super::ec::{CouplePoint, Curve, EllipticProduct, Fq, Point, PointX};
        pub use super::hooks::{depth_floor, stage_mark};
        pub use super::theta::product_isogeny_sqrt;
        crate::solver_gen::define_solver! {}
    }
}

mod run;

fn main() {
    run::main();
}

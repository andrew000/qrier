//! `bench_reconcile` сховища (`crates/qrier-store/examples/bench_reconcile.rs`) з аллокатором-перемикачем:
//! той самий код бенчмарку, вимір ціни аллокатора містка, що затирає все (ADR-0090). Режим — `QRIER_ALLOC`
//! (`examples/support/switch.rs`). Запуск: `just ffi-alloc-cost`.

#[allow(dead_code)]
#[path = "support/switch.rs"]
mod switch;

#[path = "../../qrier-store/examples/bench_reconcile.rs"]
mod bench;

#[global_allocator]
static ALLOC: switch::Switch = switch::Switch;

fn main() {
    bench::main();
}

//! WebAssembly ranking plugins.
//!
//! The boundary is real and capability-free:
//! * the module may not import ANYTHING (no host functions => no network,
//!   storage, clock or randomness; nothing to exfiltrate through);
//! * linear memory is capped (1 MiB), tables are capped, only one instance;
//! * every call runs on a fixed fuel budget (deterministic instruction metering)
//!   so infinite loops trap instead of hanging the UI;
//! * the only output is one f64 per item, sanitised by the host. Plugin output
//!   only re-orders the local feed and is never transmitted.
//!
//! ABI: export func "score"(score, age_hours, comments, author_trust,
//! has_media, title_len, upvotes, downvotes: f64) -> f64, returning a multiplier.
//! A result <= 0 or NaN hides the item; values are clamped to [1e-4, 1e4].
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

pub const MAX_MODULE_BYTES: usize = 1 << 20;
pub const MAX_MEMORY_BYTES: usize = 1 << 20;
pub const FUEL_PER_CALL: u64 = 200_000;

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("module too large")]
    TooLarge,
    #[error("plugins may not import host functions")]
    HasImports,
    #[error("wasm: {0}")]
    Wasm(String),
}

type ScoreFn = TypedFunc<(f64, f64, f64, f64, f64, f64, f64, f64), f64>;

pub struct Plugin { store: Store<StoreLimits>, func: ScoreFn }

#[derive(Clone, Copy, Debug, Default)]
pub struct PluginInput { pub score: f64, pub age_hours: f64, pub comments: f64, pub author_trust: f64, pub has_media: bool, pub title_len: f64, pub upvotes: f64, pub downvotes: f64 }

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PluginVerdict { Hide, Multiply(f64), Error }

fn w<E: std::fmt::Display>(e: E) -> PluginError { PluginError::Wasm(e.to_string()) }

impl Plugin {
    pub fn load(bytes: &[u8]) -> Result<Self, PluginError> {
        if bytes.len() > MAX_MODULE_BYTES { return Err(PluginError::TooLarge); }
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine, bytes).map_err(w)?;
        if module.imports().next().is_some() { return Err(PluginError::HasImports); }
        let limits = StoreLimitsBuilder::new().memory_size(MAX_MEMORY_BYTES).memories(1).tables(1).table_elements(10_000).instances(1).build();
        let mut store = Store::new(&engine, limits);
        store.limiter(|l| l);
        store.set_fuel(FUEL_PER_CALL).map_err(w)?;
        let linker: Linker<StoreLimits> = Linker::new(&engine);
        let instance = linker.instantiate(&mut store, &module).map_err(w)?.start(&mut store).map_err(w)?;
        let func = instance.get_typed_func::<(f64, f64, f64, f64, f64, f64, f64, f64), f64>(&store, "score").map_err(w)?;
        Ok(Self { store, func })
    }

    pub fn score(&mut self, i: &PluginInput) -> PluginVerdict {
        if self.store.set_fuel(FUEL_PER_CALL).is_err() { return PluginVerdict::Error; }
        let args = (i.score, i.age_hours, i.comments, i.author_trust, if i.has_media { 1.0 } else { 0.0 }, i.title_len, i.upvotes, i.downvotes);
        match self.func.call(&mut self.store, args) {
            Ok(v) if v.is_nan() || v <= 0.0 => PluginVerdict::Hide,
            Ok(v) => PluginVerdict::Multiply(v.clamp(1e-4, 1e4)),
            Err(_) => PluginVerdict::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARGS: &str = "(param f64 f64 f64 f64 f64 f64 f64 f64) (result f64)";

    #[test]
    fn pure_plugin_works() {
        let wat = format!("(module (func (export \"score\") {ARGS} local.get 3 f64.const 1 f64.add))");
        let mut p = Plugin::load(&wat::parse_str(&wat).unwrap()).unwrap();
        assert_eq!(p.score(&PluginInput { author_trust: 0.5, ..Default::default() }), PluginVerdict::Multiply(1.5));
        let wat = format!("(module (func (export \"score\") {ARGS} f64.const -1))");
        let mut p = Plugin::load(&wat::parse_str(&wat).unwrap()).unwrap();
        assert_eq!(p.score(&PluginInput::default()), PluginVerdict::Hide);
    }

    #[test]
    fn imports_are_rejected() {
        let wat = format!("(module (import \"env\" \"send\" (func $s (param i32))) (func (export \"score\") {ARGS} f64.const 1))");
        assert!(matches!(Plugin::load(&wat::parse_str(&wat).unwrap()), Err(PluginError::HasImports)));
    }

    #[test]
    fn infinite_loop_is_stopped_by_fuel_and_plugin_stays_usable() {
        let wat = format!("(module (func (export \"score\") {ARGS} (loop $l (br $l)) f64.const 1))");
        let mut p = Plugin::load(&wat::parse_str(&wat).unwrap()).unwrap();
        assert_eq!(p.score(&PluginInput::default()), PluginVerdict::Error);
        assert_eq!(p.score(&PluginInput::default()), PluginVerdict::Error);
    }

    #[test]
    fn memory_cap_enforced() {
        let wat = format!("(module (memory 1) (func (export \"score\") {ARGS} (drop (memory.grow (i32.const 100))) (f64.convert_i32_s (memory.size))))");
        let mut p = Plugin::load(&wat::parse_str(&wat).unwrap()).unwrap();
        // grow beyond 1 MiB must fail: memory stays at 1 page
        assert_eq!(p.score(&PluginInput::default()), PluginVerdict::Multiply(1.0));
        let big = "(module (memory 64))";
        assert!(Plugin::load(&wat::parse_str(big).unwrap()).is_err());
    }
}

use std::fmt;

/// Erro estruturado de host/módulo.
///
/// Não atravessa FFI como panic: é convertido em erro tipado nas fronteiras.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError {
    pub module: &'static str,
    pub code: &'static str,
    pub context: String,
}

impl HostError {
    pub fn new(module: &'static str, code: &'static str, context: impl Into<String>) -> Self {
        Self {
            module,
            code,
            context: context.into(),
        }
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.context.is_empty() {
            write!(f, "{}:{}", self.module, self.code)
        } else {
            write!(f, "{}:{}: {}", self.module, self.code, self.context)
        }
    }
}

impl std::error::Error for HostError {}

pub type HostResult<T> = Result<T, HostError>;

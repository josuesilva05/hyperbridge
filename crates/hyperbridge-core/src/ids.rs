use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

macro_rules! newtype_id {
    ($(#[$meta:meta])* $name:ident, $ty:ty) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub $ty);

        impl $name {
            pub const fn from_raw(raw: $ty) -> Self {
                Self(raw)
            }

            pub const fn raw(self) -> $ty {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

newtype_id!(
    /// Identificador de uma thread guest.
    GuestThreadId,
    u64
);
newtype_id!(
    /// Identificador de um processo virtual.
    ProcessId,
    u32
);
newtype_id!(
    /// Identificador de uma instância JIT do pool.
    JitInstanceId,
    u32
);
newtype_id!(
    /// Descritor de arquivo visível ao guest.
    GuestFd,
    i32
);
newtype_id!(
    /// Referência JNI opaca.
    JniRef,
    u64
);
newtype_id!(
    /// Operação assíncrona pendente (I/O worker, host call etc.).
    PendingOpId,
    u64
);

fn next_generation(generation: u32) -> u32 {
    let next = generation.wrapping_add(1);
    if next == 0 {
        1
    } else {
        next
    }
}

/// Handle geracional opaco. O tipo do recurso é carregado apenas no `PhantomData`.
pub struct Handle<T> {
    index: u32,
    generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Copy for Handle<T> {}

impl<T> Clone for Handle<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for Handle<T> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.generation == other.generation
    }
}

impl<T> Eq for Handle<T> {}

impl<T> Hash for Handle<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.generation.hash(state);
    }
}

impl<T> fmt::Debug for Handle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle({}:{})", self.index, self.generation)
    }
}

impl<T> Handle<T> {
    pub const fn index(&self) -> u32 {
        self.index
    }

    pub const fn generation(&self) -> u32 {
        self.generation
    }
}

enum Slot<T> {
    Occupied { generation: u32, value: T },
    Vacant { generation: u32 },
}

/// Tabela de handles geracionais com reciclagem de índices.
///
/// Um handle antigo nunca acessa um valor novo inserido no mesmo índice:
/// a geração é incrementada na remoção.
pub struct HandleTable<T> {
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
    occupied: usize,
}

impl<T> Default for HandleTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HandleTable<T> {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            occupied: 0,
        }
    }

    pub fn insert(&mut self, value: T) -> Handle<T> {
        if let Some(index) = self.free.pop() {
            let slot = &mut self.slots[index as usize];
            let generation = match slot {
                Slot::Vacant { generation } => *generation,
                Slot::Occupied { .. } => unreachable!("free list pointed to an occupied slot"),
            };
            *slot = Slot::Occupied { generation, value };
            self.occupied += 1;
            Handle {
                index,
                generation,
                _marker: PhantomData,
            }
        } else {
            let index = u32::try_from(self.slots.len()).expect("handle table capacity exceeded");
            let generation = 1;
            self.slots.push(Slot::Occupied { generation, value });
            self.occupied += 1;
            Handle {
                index,
                generation,
                _marker: PhantomData,
            }
        }
    }

    pub fn get(&self, handle: Handle<T>) -> Option<&T> {
        match self.slots.get(handle.index as usize)? {
            Slot::Occupied { generation, value } if *generation == handle.generation => Some(value),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, handle: Handle<T>) -> Option<&mut T> {
        match self.slots.get_mut(handle.index as usize)? {
            Slot::Occupied { generation, value } if *generation == handle.generation => Some(value),
            _ => None,
        }
    }

    pub fn remove(&mut self, handle: Handle<T>) -> Option<T> {
        let slot = self.slots.get_mut(handle.index as usize)?;
        match slot {
            Slot::Occupied { generation, .. } if *generation == handle.generation => {
                let next = next_generation(*generation);
                let old = std::mem::replace(slot, Slot::Vacant { generation: next });
                self.free.push(handle.index);
                self.occupied -= 1;
                match old {
                    Slot::Occupied { value, .. } => Some(value),
                    Slot::Vacant { .. } => unreachable!(),
                }
            }
            _ => None,
        }
    }

    pub fn len(&self) -> usize {
        self.occupied
    }

    pub fn is_empty(&self) -> bool {
        self.occupied == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_ids_are_distinct_and_roundtrip() {
        let tid = GuestThreadId::from_raw(7);
        assert_eq!(tid.raw(), 7);
        assert_eq!(ProcessId::from_raw(7).raw(), 7);
        assert_ne!(JitInstanceId::from_raw(1), JitInstanceId::from_raw(2));
    }

    #[test]
    fn handle_table_rejects_stale_handles_and_recycles_slots() {
        let mut table = HandleTable::new();
        let first = table.insert("a".to_string());
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(first).map(String::as_str), Some("a"));

        assert_eq!(table.remove(first), Some("a".to_string()));
        assert_eq!(table.get(first), None);
        assert_eq!(table.remove(first), None);
        assert!(table.is_empty());

        let second = table.insert("b".to_string());
        assert_eq!(second.index(), first.index());
        assert_ne!(second.generation(), first.generation());
        assert_eq!(table.get(first), None);
        assert_eq!(table.get(second).map(String::as_str), Some("b"));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn handle_table_get_mut_and_stale_handle_after_reuse() {
        let mut table = HandleTable::new();
        let h = table.insert(10u32);
        *table.get_mut(h).unwrap() += 5;
        assert_eq!(table.get(h), Some(&15));
        assert_eq!(table.remove(h), Some(15));
        let new = table.insert(20u32);
        assert_eq!(table.get(h), None);
        assert_eq!(table.get(new), Some(&20));
    }
}

-- Constructive definitions (ZERO `axiom`, ZERO `sorry`, ZERO `admit`) for the 4 Rust `core`
-- primitives referenced by the Charon -> Aeneas extraction of `zk-fv-cores`.
module
public import Aeneas
public import ZkFvCores.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

set_option maxHeartbeats 1000000
set_option maxRecDepth 2048
open zk_fv_cores

/-- [core::cmp::impls::{impl core::cmp::PartialEq<bool> for bool}::ne] -/
@[rust_fun "core::cmp::impls::{core::cmp::PartialEq<bool, bool>}::ne"]
def Bool.Insts.CoreCmpPartialEqBool.ne (a b : Bool) : Result Bool :=
  ok (a != b)

/-- [core::convert::num::{impl core::convert::TryFrom<u128, core::num::error::TryFromIntError> for u64}::try_from] -/
@[rust_fun
  "core::convert::num::{core::convert::TryFrom<u64, u128, core::num::error::TryFromIntError>}::try_from"]
def U64.Insts.CoreConvertTryFromU128TryFromIntError.try_from
    (i : Std.U128) :
    Result (core.result.Result Std.U64 core.num.error.TryFromIntError) :=
  core.num.tryFromUScalar .U64 i

/-- [core::num::{i64}::checked_neg] -/
@[rust_fun "core::num::{i64}::checked_neg"]
def core.num.I64.checked_neg (x : Std.I64) : Result (Option Std.I64) :=
  ok (Option.ofResult (IScalar.neg x))

/-- [core::option::{impl core::cmp::PartialEq<core::option::Option<T>> for core::option::Option<T>}::eq] -/
@[rust_fun
  "core::option::{core::cmp::PartialEq<core::option::Option<@T>, core::option::Option<@T>>}::eq"]
def core.option.Option.Insts.CoreCmpPartialEqOption.eq
    {T : Type _} (cmpPartialEqInst : core.cmp.PartialEq T T)
    (a b : Option T) : Result Bool :=
  match a, b with
  | none, none => ok true
  | some x, some y => cmpPartialEqInst.eq x y
  | _, _ => ok false

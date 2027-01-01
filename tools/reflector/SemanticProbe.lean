import Lean

/- Trusted verifier component. Invoke after the glue theorem in the same environment.
   Only the theorem name and the two binder counts come from the trusted assembler. -/
namespace ProofMesh.Reflector
open Lean Meta

private inductive Verdict where
  | pass | inconclusive | equivalent | duplicate | trivialChild | unused

private def Verdict.code : Verdict → String
  | .pass => "PASS"
  | .inconclusive => "REFLECTOR_PROBE_INCONCLUSIVE"
  | .equivalent => "REFLECTOR_EQUIVALENT_TO_PARENT"
  | .duplicate => "REFLECTOR_DUPLICATE_CHILD"
  | .trivialChild => "REFLECTOR_TRIVIAL_CHILD"
  | .unused => "REFLECTOR_UNUSED_CHILD"

private def budget (deadline : Nat) : MetaM Unit := do
  checkSystem "ProofMesh.Reflector"
  if (← IO.monoMsNow) ≥ deadline then throwError "{Verdict.inconclusive.code}"

/-- All attempts are speculative. Never expose a partially solved goal, diagnostics,
    generated declarations or assignments to subsequent attempts. -/
private def closes (target : Expr) (tac : Syntax) : MetaM Bool :=
  withoutModifyingState do
    try
      let goal ← mkFreshExprSyntheticOpaqueMVar target
      let (rest, _) ← Elab.runTactic goal.mvarId! tac { errToSorry := false }
      unless rest.isEmpty do return false
      let proof ← instantiateMVars goal
      if proof.hasMVar || proof.hasSorry then return false
      check proof
      isDefEq (← inferType proof) target
    catch _ => return false

/-- Mathlib provides tauto. Lean-only jobs must still run all core probes. -/
private def tauto? (implication : Bool) : MetaM (Option Syntax) := do
  let text := if implication then "(intro h; tauto)" else "tauto"
  return (Parser.runParserCategory (← getEnv) `tactic text).toOption

private def solved (target : Expr) (tac : Syntax) (extra : Option Syntax)
    (deadline : Nat) : MetaM Bool := do
  budget deadline
  if ← closes target tac then return true
  let some t := extra | return false
  budget deadline
  closes target t

private def scan (parent : Expr) (types : Array Expr)
    (existing deadline : Nat) : MetaM Verdict := do
  let direct ← `(tactic| first | trivial | rfl | decide | omega | simp)
  let arrow ← `(tactic| (intro h; first | exact h | exact h.symm | simpa using h))
  let simple ← tauto? false
  let reverse ← tauto? true
  for i in [existing:types.size] do
    budget deadline
    if ← isDefEq parent types[i]! then return .equivalent
    for j in [:i] do
      budget deadline
      if ← isDefEq types[j]! types[i]! then return .duplicate

  for i in [existing:types.size] do
    if ← solved types[i]! direct simple deadline then return .trivialChild
  for i in [existing:types.size] do
    let child := types[i]!
    if ← solved (← mkArrow parent child) arrow reverse deadline then
      -- With exactly one hypothesis the already checked glue theorem itself
      -- witnesses child → parent. Multi-premise glue does not establish that.
      if types.size == 1 then return .equivalent
      if ← solved (← mkArrow child parent) arrow reverse deadline then return .equivalent

  return .pass

/-- Discard unused constructor fields before counting local hypotheses. Both
    kernel projections and projection functions such as `And.left` can hide
    references under a binder. Reduce projections, identity wrappers and
    reducible matches, recursors and conditionals, without normalizing arbitrary
    theorem bodies. A selected function can expose another beta redex. -/
private def reduceFields (proof : Expr) (deadline : Nat) : MetaM Expr :=
  Meta.transform proof (pre := fun e => do
    if !e.hasFVar then return .done e
    budget deadline
    return .continue) (post := fun e => do
      if e.isHeadBetaTarget then return .visit e.headBeta
      let args := e.getAppArgs
      match e.getAppFn.consumeMData with
      | .proj _ i value =>
        let some field ← projectCore? value.consumeMData i | return .done e
        return .visit (mkAppN field args)
      | .const fn _ =>
        if fn == ``id && args.size ≥ 2 then
          return .visit (mkAppN args[1]! (args.extract 2))
        if fn == ``Function.const || fn == ``And.elim || fn == ``ite || fn == ``dite then
          if let some body ← unfoldDefinition? e then return .visit body
        if let some body ← reduceRecMatcher? e then return .visit body
        let some info ← getProjectionFnInfo? fn | return .done e
        let some value := args[info.numParams]? | return .done e
        let some field ← projectCore? value.consumeMData info.i | return .done e
        return .visit (mkAppN field (args.extract (info.numParams + 1)))
      | _ => return .done e)

private def dependencies (args : Array Expr) (value : Expr) (existing deadline : Nat) :
    MetaM Verdict := do
  -- The actual glue format uses local hypotheses. Constants alone cannot see
  -- those, so inspect free variables after applying the theorem to its binders.
  budget deadline
  let proof ← zetaReduce (← Core.betaReduce (mkAppN value args))
  if proof.getUsedConstants.contains ``sorryAx then return .inconclusive
  let proof ← reduceFields proof deadline
  for i in [existing:args.size] do
    budget deadline
    unless proof.containsFVar args[i]!.fvarId! do return .unused
  return .pass

private def inspectGlue (decl : Name) (count existing deadline : Nat) :
    MetaM Verdict := do
  let .thmInfo info ← getConstInfo decl | return .inconclusive
  if info.value.hasSorry || existing ≥ count then return .inconclusive
  let lctx ← getLCtx
  let instances ← getLocalInstances
  forallBoundedTelescope info.type (some count) fun args parent => do
    if args.size != count then return .inconclusive
    let types ← args.mapM inferType
    for type in types.push parent do
      if !(← isProp type) || args.any (fun a => type.containsFVar a.fvarId!) then
        return .inconclusive
    -- Never let a tactic see the proposed child (or a sibling) as a hypothesis.
    let result ← withLCtx lctx instances <| scan parent types existing deadline
    if let .pass := result then dependencies args info.value existing deadline
    else return result

/-- Check an elaborated glue theorem. `count` counts explicit dependency binders;
    `existing` excludes pre-existing dependencies from new-child obligations.
    Heartbeats are shared by the entire scan, not reset for each tactic. -/
private def evaluate (decl : Name) (count existing : Nat) : MetaM Verdict := do
  let deadline := (← IO.monoMsNow) + 500
  let remaining ← getRemainingHeartbeats
  -- Core counts 1000 internal heartbeats per maxHeartbeats option unit.
  let cap := 50_000 * 1000
  let limit := if (← getMaxHeartbeats) == 0 then cap else min remaining cap
  if limit == 0 then return .inconclusive
  let start ← IO.getNumHeartbeats
  tryCatchRuntimeEx (do
    withTheReader Core.Context (fun ctx =>
      { ctx with initHeartbeats := start, maxHeartbeats := limit }) do
      let found ← inspectGlue decl count existing deadline
      budget deadline
      return found) (fun _ => pure .inconclusive)

def check (decl : Name) (count existing : Nat) : MetaM Unit := do
  let result ← evaluate decl count existing
  if let .pass := result then pure () else throwError "{result.code}"

/-- Only closed verifier-owned verdicts can reach the wire, never messages from Lean. -/
def report (decl : Name) (count existing : Nat) : MetaM Unit := do
  let result ← evaluate decl count existing
  IO.println ("ProofMeshReflectorV1:" ++ result.code)

end ProofMesh.Reflector

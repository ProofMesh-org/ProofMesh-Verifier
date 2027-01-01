/- Run in the same compilation unit as SemanticProbe.lean. No Mathlib required.
   All examples elaborate as proofs before checking the quality of the split. -/

namespace ProofMesh.ReflectorFixtures
open ProofMesh.Reflector
opaque A : Prop
opaque B : Prop
opaque C : Prop
opaque F : Nat → Prop
opaque a : Nat
opaque b : Nat
abbrev Alias := A
abbrev Wrapped {P : Prop} := P

theorem case_direct (h0 : A) : A :=
  h0
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_direct 1 0

theorem case_abbrev (h0 : Alias) : A :=
  h0
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_abbrev 1 0

theorem case_implicit (h0 : Wrapped (P := A)) : A :=
  h0
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_implicit 1 0

theorem case_local_let (h0 : (let p := A; p)) : A :=
  h0
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_local_let 1 0

theorem case_neg (h0 : ¬¬ A) : A :=
  Classical.byContradiction h0
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_neg 1 0

theorem case_and_true (h0 : A ∧ True) : A :=
  h0.1
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_and_true 1 0

theorem case_forall_true (h0 : ∀ _ : True, A) : A :=
  h0 True.intro
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_forall_true 1 0

theorem case_symm (h0 : a = b) : b = a :=
  h0.symm
/-- error: REFLECTOR_EQUIVALENT_TO_PARENT -/
#guard_msgs in
run_meta check ``case_symm 1 0

theorem case_nonadjacent (h0 : A) (h1 : B) (h2 : Alias) : A ∧ B ∧ A :=
  ⟨h0, h1, h2⟩
/-- error: REFLECTOR_DUPLICATE_CHILD -/
#guard_msgs in
run_meta check ``case_nonadjacent 3 0

theorem case_nat_easy (h0 : A) (h1 : 0 < 1) : A ∧ 0 < 1 :=
  ⟨h0, h1⟩
/-- error: REFLECTOR_TRIVIAL_CHILD -/
#guard_msgs in
run_meta check ``case_nat_easy 2 0

theorem case_unused (h0 : A) (h1 : B) (_h2 : C) : A ∧ B :=
  ⟨h0, h1⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused 3 0

theorem case_unused_nested (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  let t := h2; let _ := t; ⟨h0, h1⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_nested 3 0

theorem case_unused_beta (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  (fun (_ : C) => ⟨h0, h1⟩) h2
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_beta 3 0

theorem case_unused_proj (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, (And.intro h1 h2).left⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_proj 3 0

theorem case_unused_whole (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  (And.intro (And.intro h0 h1) h2).left
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_whole 3 0

theorem case_unused_nested_proj (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  let p := And.intro h2 (And.intro h0 h1)
  ⟨p.right.left, p.right.right⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_nested_proj 3 2

theorem case_unused_proj_apply (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, (And.intro (fun _ : C => h1) h0).left h2⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_proj_apply 3 0

theorem case_unused_under_lambda (h0 : ∀ n : Nat, F n) (h1 : B) (h2 : C) :
    ∀ n : Nat, F n ∧ B :=
  fun n => ⟨(And.intro h2 (h0 n)).right, h1⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_under_lambda 3 0

theorem case_unused_id (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, (id (And.intro h1 h2)).left⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_id 3 0

theorem case_unused_match (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, match And.intro h2 h1 with | ⟨_, y⟩ => y⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_match 3 0

theorem case_essential_match (h0 : A) (h1 : B) : B ∧ A :=
  match And.intro h0 h1 with | ⟨x, y⟩ => ⟨y, x⟩
run_meta check ``case_essential_match 2 0

theorem case_unused_const (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, Function.const C h1 h2⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_const 3 0

theorem case_unused_rec (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, And.rec (motive := fun _ : B ∧ C => B) (fun x _ => x) (And.intro h1 h2)⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_rec 3 0

theorem case_unused_cases (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, by
    have u : B ∧ C := ⟨h1, h2⟩
    cases u with
    | intro x _ => exact x⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_cases 3 0

theorem case_unused_elim (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, And.elim (fun x _ => x) (And.intro h1 h2)⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_elim 3 0

theorem case_unused_ite (h0 : A) (h1 : B) (h2 : C) : A ∧ B :=
  ⟨h0, (if True then (fun _ : C => h1) else (fun _ : C => h1)) h2⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_ite 3 0

theorem case_unused_dite (h0 : A) (h1 : B) (h2 : A → B) : A ∧ B :=
  ⟨h0, if _h : False then h2 h0 else h1⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_dite 3 0

theorem case_essential_const (h0 : A) (h1 : B) : A ∧ B :=
  ⟨h0, Function.const A h1 h0⟩
run_meta check ``case_essential_const 2 0

theorem case_essential_rec (h0 : A) (h1 : B) : B ∧ A :=
  And.rec (motive := fun _ : A ∧ B => B ∧ A) (fun x y => ⟨y, x⟩) (And.intro h0 h1)
run_meta check ``case_essential_rec 2 0

theorem case_essential_elim (h0 : A) (h1 : B) : B ∧ A :=
  And.elim (fun x y => ⟨y, x⟩) (And.intro h0 h1)
run_meta check ``case_essential_elim 2 0

theorem case_essential_ite (h0 : A) (h1 : B) : A ∧ B :=
  ⟨h0, (if True then (fun b : B => b) else (fun b : B => b)) h1⟩
run_meta check ``case_essential_ite 2 0

theorem case_unused_new (h0 : A) (h1 : B) (_h2 : C) : A ∧ B :=
  ⟨h0, h1⟩
/-- error: REFLECTOR_UNUSED_CHILD -/
#guard_msgs in
run_meta check ``case_unused_new 3 2

theorem case_shared_new (h0 : A) (h1 : Alias) : A ∧ A :=
  ⟨h0, h1⟩
/-- error: REFLECTOR_DUPLICATE_CHILD -/
#guard_msgs in
run_meta check ``case_shared_new 2 1

theorem case_ordinary (h0 : A) (h1 : B) : A ∧ B :=
  ⟨h0, h1⟩
run_meta check ``case_ordinary 2 0

theorem case_essential_let (h0 : A) (h1 : B) : A ∧ B :=
  let p := h1; ⟨h0, p⟩
run_meta check ``case_essential_let 2 0

theorem case_essential_proj (h0 : A) (h1 : B) : B ∧ A :=
  let p := And.intro h0 h1
  ⟨p.right, p.left⟩
run_meta check ``case_essential_proj 2 0

theorem case_proj_of_child (h0 : A ∧ C) (h1 : B) : A ∧ B :=
  ⟨h0.left, h1⟩
run_meta check ``case_proj_of_child 2 0

theorem case_existing_easy (_h0 : 0 < 1) (h1 : A) (h2 : B) : A ∧ B :=
  ⟨h1, h2⟩
run_meta check ``case_existing_easy 3 1

theorem case_genuine_implication (h0 : A) (h1 : A → B) : B :=
  h1 h0
run_meta check ``case_genuine_implication 2 0

theorem case_forall_parent (h0 : ∀ n : Nat, F n) (h1 : B) : ∀ n : Nat, F n ∧ B :=
  fun n => ⟨h0 n, h1⟩
run_meta check ``case_forall_parent 2 0

-- Existing prerequisites need not be used.
theorem prior (_r : C) (p : A) (q : B) : A ∧ B := ⟨p, q⟩
run_meta check ``prior 3 1

/-- error: REFLECTOR_PROBE_INCONCLUSIVE -/
#guard_msgs in
run_meta check ``case_ordinary 3 0

-- A caller with only one internal heartbeat left must not get another 50k.
/-- error: REFLECTOR_PROBE_INCONCLUSIVE -/
#guard_msgs in
run_meta do
  let now ← IO.getNumHeartbeats
  withTheReader Lean.Core.Context (fun c => {c with initHeartbeats := now, maxHeartbeats := 1}) do
    check ``case_ordinary 2 0

end ProofMesh.ReflectorFixtures

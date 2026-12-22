(* requires: conf_a *)
(* Driver for Conf_A: the field of pqtr-sched's sharing, Shamir sharing over it, and sharing
   along a formula.

   A formula is read in preorder: "0 <roster> <position>" is an atom, "1 <k> <c>" followed by
   c formulas is a k-of-c gate. *)
local
  open Conf
  structure A = Conf_A
  fun formula ts =
    case small ts of
      (0, ts) => let val (a, ts) = pair int int ts in (A.Atom a, ts) end
    | (1, ts) =>
        let
          val (k, ts) = int ts
          val (c, ts) = small ts
          val (fs, ts) = times c formula ts
        in (A.Gate (A.nat_of_integer k, fs), ts) end
    | _ => raise Bad "not a formula"
  val atoms = list (pair int int)
  val vecs = list (list int)
  fun bin f ts =
    let val (a, ts) = int ts val (b, ts) = int ts in done ts; wint (f a b) end
in
val () = register "g16_add" (bin A.conf_g16_add)
val () = register "g16_mul" (bin A.conf_g16_mul)
val () = register "g16_inv" (fn ts => let val (a, ts) = int ts in done ts; wint (A.conf_g16_inv a) end)
(* g16_inv_range <lo> <n> -> the inverses of the elements lo, ..., lo + n - 1 *)
val () = register "g16_inv_range" (fn ts =>
  let val (lo, ts) = int ts val (n, ts) = int ts
  in done ts; wlist wint (A.conf_g16_inv_range lo n) end)
(* g16_shamir_eval <secret vector> <coefficient vectors> <x> -> share vector *)
val () = register "g16_shamir_eval" (fn ts =>
  let val (s, ts) = list int ts val (cs, ts) = vecs ts val (x, ts) = int ts
  in done ts; wlist wint (A.conf_g16_shamir_eval s cs x) end)
(* g16_interp <width> <points: (x, vector)> -> the value at 0 *)
val () = register "g16_interp" (fn ts =>
  let val (w, ts) = int ts val (pts, ts) = list (pair int (list int)) ts
  in done ts; wlist wint (A.conf_g16_interp w pts) end)
val () = register "f_wf" (fn ts => let val (f, ts) = formula ts in done ts; wbool (A.conf_wf f) end)
val () = register "f_sat" (fn ts =>
  let val (a, ts) = atoms ts val (f, ts) = formula ts in done ts; wbool (A.conf_sat a f) end)
val () = register "f_leaf_paths" (fn ts =>
  let val (f, ts) = formula ts in done ts; wlist (wlist wint) (A.conf_leaf_paths f) end)
val () = register "f_leaf_atoms" (fn ts =>
  let val (f, ts) = formula ts in done ts; wlist (wpair wint wint) (A.conf_leaf_atoms f) end)
val () = register "f_gate_ks" (fn ts =>
  let val (f, ts) = formula ts in done ts; wlist wint (A.conf_gate_ks f) end)
(* f_dist <formula> <root secret> <per gate, in preorder: coefficient vectors> -> leaf shares *)
val () = register "f_dist" (fn ts =>
  let val (f, ts) = formula ts val (s, ts) = list int ts val (rs, ts) = list vecs ts
  in done ts; wlist (wlist wint) (A.conf_dist f s rs) end)
(* f_recon <width> <atoms> <formula> <leaf shares> -> root secret *)
val () = register "f_recon" (fn ts =>
  let
    val (w, ts) = int ts val (a, ts) = atoms ts
    val (f, ts) = formula ts val (sh, ts) = vecs ts
  in done ts; wlist wint (A.conf_recon w a f sh) end)
(* Paths in the tree are lists of bits, 0 or 1. *)
(* ggm_punct <path> -> the positions kept after puncturing a fresh tree at the path *)
val () = register "ggm_punct" (fn ts =>
  let val (p, ts) = list int ts in done ts; wlist (wlist wint) (A.conf_punct p) end)
val () = register "ggm_diverge" (fn ts =>
  let val (q, ts) = list int ts val (p, ts) = list int ts
  in done ts; wbool (A.conf_diverge q p) end)
(* ticket_bits <depth> <index> -> the index's bits, most significant first *)
val () = register "ticket_bits" (fn ts =>
  let val (d, ts) = int ts val (j, ts) = int ts in done ts; wlist wint (A.conf_bitsof d j) end)
(* ticket_cover <depth> <included tickets> -> the cover's paths, left to right *)
val () = register "ticket_cover" (fn ts =>
  let val (d, ts) = int ts val (s, ts) = list int ts
  in done ts; wlist (wlist wint) (A.conf_cover d s) end)
end

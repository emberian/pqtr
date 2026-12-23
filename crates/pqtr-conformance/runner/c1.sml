(* requires: conf_c1 *)
(* Driver for Conf_C1: Decomp on centred integers, the field of pqtr-c1's main profile, the
   ring identities at scalars, and the agreement rule. *)
local
  open Conf
  structure C = Conf_C1
  fun bin f ts =
    let val (a, ts) = int ts val (b, ts) = int ts in done ts; wint (f a b) end
  fun ints k ts = let val (xs, ts) = times k int ts in done ts; xs end
  (* <alphas by validator> <coefficients> <who: the validator of each received value> <values> *)
  fun points ts =
    let
      val (alphas, ts) = list int ts
      val (cfs, ts) = list int ts
      val (who, ts) = list int ts
      val (ys, ts) = list int ts
    in done ts; (alphas, cfs, who, ys) end
in
(* c1_decomp <beta> <c> -> c0 c1, for a centred integer c *)
val () = register "c1_decomp" (fn ts =>
  let val (b, ts) = int ts val (c, ts) = int ts
  in done ts; wpair wint wint (C.conf_decomp b c) end)
(* c1_m_decomp <q> <beta> -> the bound on |c0| *)
val () = register "c1_m_decomp" (bin C.conf_M_decomp)
val () = register "c1_add" (bin C.conf_zc_add)
val () = register "c1_sub" (bin C.conf_zc_sub)
val () = register "c1_mul" (bin C.conf_zc_mul)
val () = register "c1_inv" (fn ts => let val (a, ts) = int ts in done ts; wint (C.conf_zc_inv a) end)
(* c1_syn a h p0 p1 p3; c1_pk_b beta a s s'; c1_fid a b h z0 z1 c0 z3 *)
val () = register "c1_syn" (fn ts =>
  case ints 5 ts of [a, h, p0, p1, p3] => wint (C.conf_syn a h p0 p1 p3) | _ => raise Bad "c1_syn")
val () = register "c1_pk_b" (fn ts =>
  case ints 4 ts of [b, a, s, s'] => wint (C.conf_pk_b b a s s') | _ => raise Bad "c1_pk_b")
val () = register "c1_fid" (fn ts =>
  case ints 7 ts of [a, b, h, z0, z1, c0, z3] => wint (C.conf_Fid a b h z0 z1 c0 z3) | _ => raise Bad "c1_fid")
(* c1_agreeing ... -> the positions whose value lies on the polynomial *)
val () = register "c1_agreeing" (fn ts =>
  let val (alphas, cfs, who, ys) = points ts in wlist wint (C.conf_agreeing alphas cfs who ys) end)
(* c1_certified <f> <need> ... -> degree at most f and at least need agreements *)
val () = register "c1_certified" (fn ts =>
  let
    val (f, ts) = int ts
    val (need, ts) = int ts
    val (alphas, cfs, who, ys) = points ts
  in wbool (C.conf_certified f need alphas cfs who ys) end)
(* c1_decode_comb <f> <need> <alphas by validator> <who> <list of combination coefficient lists>
   <list of rows> -> "0", or "1" <value at 0> <agreeing positions> <the other positions> *)
val () = register "c1_decode_comb" (fn ts =>
  let
    val (f, ts) = int ts
    val (need, ts) = int ts
    val (alphas, ts) = list int ts
    val (who, ts) = list int ts
    val (cs, ts) = list (list int) ts
    val (rows, ts) = list (list int) ts
  in
    done ts;
    woption (fn (v, (ag, off)) => words [wlist wint v, wlist wint ag, wlist wint off])
      (C.conf_decode_comb f need alphas who cs rows)
  end)
(* c1_poly <coefficients> <x> *)
val () = register "c1_poly" (fn ts =>
  let val (cfs, ts) = list int ts val (x, ts) = int ts in done ts; wint (C.conf_zc_poly cfs x) end)
end

(* requires: conf_tske *)
(* Driver for Conf_TSKE: the field of pqtr-tske, the dealer count, the choice of signs, the
   fingerprint of a share, and the key that 2f + 1 shares determine. *)
local
  open Conf
  structure T = Conf_TSKE
  fun bin f ts =
    let val (a, ts) = int ts val (b, ts) = int ts in done ts; wint (f a b) end
  fun un f ts = let val (a, ts) = int ts in done ts; wint (f a) end
  (* <rows> <q> <bound> <per candidate: one flag per dealer, 1 = plus> <per dealer: its projection> *)
  fun signs ts =
    let
      val (rows, ts) = int ts
      val (q, ts) = int ts
      val (bound, ts) = int ts
      val (epss, ts) = list (list bool) ts
      val (vs, ts) = list (list int) ts
    in done ts; (rows, q, bound, epss, vs) end
  (* <8 rows of weights> <vector> <vector> *)
  fun three ts =
    let
      val (ws, ts) = list (list int) ts
      val (a, ts) = list int ts
      val (b, ts) = list int ts
    in done ts; (ws, a, b) end
in
val () = register "tk_add" (bin T.conf_zq_add)
val () = register "tk_sub" (bin T.conf_zq_sub)
val () = register "tk_mul" (bin T.conf_zq_mul)
val () = register "tk_pow" (bin T.conf_zq_pow)
val () = register "tk_neg" (un T.conf_zq_neg)
val () = register "tk_inv" (un T.conf_zq_inv)
(* tk_privacy <f> <dealers> *)
val () = register "tk_privacy" (bin T.conf_privacy_threshold)
(* tk_ssum <one flag per term, 1 = plus> <integers> -> the signed sum *)
val () = register "tk_ssum" (fn ts =>
  let val (eps, ts) = list bool ts val (xs, ts) = list int ts
  in done ts; wint (T.conf_ssum eps xs) end)
(* tk_passes ... -> one flag per candidate; tk_chosen ... -> the first candidate that passes *)
val () = register "tk_passes" (fn ts =>
  let val (rows, q, bound, epss, vs) = signs ts
  in wlist wbool (T.conf_sign_passes rows q bound epss vs) end)
val () = register "tk_chosen" (fn ts =>
  let val (rows, q, bound, epss, vs) = signs ts
  in woption wint (T.conf_sign_chosen rows q bound epss vs) end)
(* vectors of 1024 coordinates; fingerprints of 8 rows *)
val () = register "tk_dot" (fn ts =>
  let val (w, ts) = list int ts val (x, ts) = list int ts
  in done ts; wint (T.conf_dot w x) end)
(* tk_fpr <rho> <share> <mask> -> rho . share + mask *)
val () = register "tk_fpr" (fn ts =>
  let val (ws, sigma, mu) = three ts in wlist wint (T.conf_fpr ws sigma mu) end)
(* tk_mask_of <rho> <fingerprint> <share> -> fingerprint - rho . share *)
val () = register "tk_mask_of" (fn ts =>
  let val (ws, psi, sigma) = three ts in wlist wint (T.conf_mask_of ws psi sigma) end)
(* tk_fp <weights on 2320 coordinates> <secrets> <d coefficient vectors> -> d + 1 coefficients *)
val () = register "tk_fp" (fn ts =>
  let
    val (w, ts) = list int ts
    val (s, ts) = list int ts
    val (cs, ts) = list (list int) ts
  in done ts; wlist wint (T.conf_fp w s cs) end)
(* tk_rebuild_ok <d> <points> <shares> <s> <coefficients>: do s and the coefficients explain
   the shares at d + 1 distinct points (then s is the model's rebuilt value) *)
val () = register "tk_rebuild_ok" (fn ts =>
  let
    val (d, ts) = int ts
    val (ps, ts) = list int ts
    val (vs, ts) = list int ts
    val (s, ts) = int ts
    val (cs, ts) = list int ts
  in done ts; wbool (T.conf_rebuild_ok d ps vs s cs) end)
(* tk_shamir_eval <s> <coefficients> <x> *)
val () = register "tk_shamir_eval" (fn ts =>
  let
    val (s, ts) = int ts
    val (cs, ts) = list int ts
    val (x, ts) = int ts
  in done ts; wint (T.conf_zq_shamir_eval s cs x) end)
end

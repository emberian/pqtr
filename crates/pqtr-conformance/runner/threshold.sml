(* requires: conf_threshold *)
(* Driver for Conf_Threshold: GF(3329) arithmetic and Shamir evaluation. *)
local
  open Conf
  structure G = Conf_Threshold
  fun bin f ts =
    let val (a, ts) = int ts val (b, ts) = int ts in done ts; wint (f a b) end
  fun un f ts = let val (a, ts) = int ts in done ts; wint (f a) end
in
val () = register "gf_add" (bin G.conf_gf_add)
val () = register "gf_sub" (bin G.conf_gf_sub)
val () = register "gf_mul" (bin G.conf_gf_mul)
val () = register "gf_pow" (bin G.conf_gf_pow)
val () = register "gf_neg" (un G.conf_gf_neg)
val () = register "gf_inv" (un G.conf_gf_inv)
val () = register "gf_points" (fn ts =>
  let val (n, ts) = int ts in done ts; wlist wint (G.conf_gf_points n) end)
(* shamir_eval <secret vector> <list of coefficient vectors> <x> -> share vector *)
val () = register "shamir_eval" (fn ts =>
  let
    val (s, ts) = list int ts
    val (cs, ts) = list (list int) ts
    val (x, ts) = int ts
  in done ts; wlist wint (G.conf_shamir_eval s cs x) end)
end

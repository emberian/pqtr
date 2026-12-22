(* requires: conf_keybits *)
(* Driver for Conf_Keybits: square-root bits at 3329, the centred binomial coefficients, and
   the key of the release game as a function of the bit candidates. *)
local
  open Conf
  structure K = Conf_Keybits
  fun un rd w f ts = let val (a, ts) = rd ts in done ts; w (f a) end
in
(* residues *)
val () = register "kb_sq" (un int wint K.conf_sq)
val () = register "kb_bit" (un int wbool K.conf_bit)
val () = register "kb_half" (fn ts => (done ts; wint K.conf_half))
(* kb_croot y -> option: the canonical root of a nonzero square, nothing otherwise *)
val () = register "kb_croot" (un int (woption wint) K.conf_croot)
(* the field type *)
val () = register "kb_gf_res" (un int wint K.conf_gf_res)
val () = register "kb_gf_bit" (un int wbool K.conf_gf_bit)
(* kb_cbd <bits> -> coefficients, one per four bits *)
val () = register "kb_cbd" (un (list bool) (wlist wint) K.conf_cbd_coeffs)
(* kb_mpc_key <field elements> -> <their squares> <coefficients of the bits> *)
val () = register "kb_mpc_key" (un (list int) (wpair (wlist wint) (wlist wint)) K.conf_mpc_key)
end

(* requires: conf_shared_z *)
(* Driver for Conf_Shared_Z: z from the shared randomness. *)
local
  open Conf
  structure Z = Conf_Shared_Z
  fun un f ts = let val (rs, ts) = list int ts in done ts; wint (f rs) end
in
(* z_int <field elements> -> their integer in base 3329, least significant first *)
val () = register "z_int" (un Z.conf_zint)
(* z_of <field elements> -> that integer modulo 2^256 *)
val () = register "z_of" (un Z.conf_z_of)
end

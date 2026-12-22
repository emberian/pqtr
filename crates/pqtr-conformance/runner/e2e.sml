(* requires: conf_e2e *)
(* Driver for Conf_E2E: the unique decoder of Availability.thy as a search, and Lagrange
   interpolation, over GF(3329). *)
local
  open Conf
  structure E = Conf_E2E
  (* a decoding: 0, or 1 <values at the targets> <positions the board has wrong> *)
  fun wres NONE = "0"
    | wres (SOME (vals, bad)) = words ["1", wlist wint vals, wlist wint bad]
in
(* rs_decode <points> <degree> <board: list of optional values> <targets> *)
val () = register "rs_decode" (fn ts =>
  let
    val (xs, ts) = list int ts
    val (d, ts) = int ts
    val (ys, ts) = list (option int) ts
    val (tg, ts) = list int ts
  in done ts; wres (E.conf_rs_decode xs d ys tg) end)
(* vec_decode <points> <degree> <width> <board: list of optional vectors> <targets>
   -> one decoding per coordinate *)
val () = register "vec_decode" (fn ts =>
  let
    val (xs, ts) = list int ts
    val (d, ts) = int ts
    val (w, ts) = int ts
    val (cols, ts) = list (option (list int)) ts
    val (tg, ts) = list int ts
  in done ts; wlist wres (E.conf_vec_decode xs d w cols tg) end)
(* lagrange <points (x, y)> <t> -> value at t of the interpolation *)
val () = register "lagrange" (fn ts =>
  let
    val (pts, ts) = list (pair int int) ts
    val (t, ts) = int ts
  in done ts; wint (E.conf_lagrange pts t) end)
end

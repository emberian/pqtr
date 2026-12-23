(* requires: conf_linear *)
(* Driver for Conf_Linear: route M of pqtr-sched at p = 2^32 - 5.
     lin_field <add|sub|mul> a b | lin_field inv a            -> a residue
     lin_share <list r> <list of lists cs> <j>                 -> member j's share (j from 0)
     lin_masked <list x> <list r>                              -> x + r
     lin_msum <w> <list of (<list r> <list of lists cs>)> <j>  -> member j's sum over the orders
     lin_accepts <n> <batch>                                   -> does the batch rule accept it
     lin_member_sum <dg> <pv> <dc> <w> <j> <batch>             -> member j's sum over the batch
   where an order of a batch is  head <list ct> <list of lists padded-share>,
     dg = list of ((head <list ct>) digest), pv = list of ((secret digest member) <list pad>),
     dc = list of (ct secret), all of them numbers the test gives to distinct values. *)
local
  open Conf
  structure T = Conf_Linear
  val ints = list int
  val order = pair int (pair ints (list ints))
in
val () = register "lin_field" (fn ts =>
  case tok ts of
    ("inv", ts) => let val (a, ts) = int ts in done ts; wint (T.conf_zp_inv a) end
  | (op', ts) =>
      let
        val (a, ts) = int ts
        val (b, ts) = int ts
        val f = case op' of "add" => T.conf_zp_add | "sub" => T.conf_zp_sub | "mul" => T.conf_zp_mul
                | _ => raise Bad ("not an operation: " ^ op')
      in done ts; wint (f a b) end)
val () = register "lin_share" (fn ts =>
  let val (r, ts) = ints ts val (cs, ts) = list ints ts val (j, ts) = int ts
  in done ts; wlist wint (T.conf_lin_share r cs j) end)
val () = register "lin_masked" (fn ts =>
  let val (x, ts) = ints ts val (r, ts) = ints ts
  in done ts; wlist wint (T.conf_lin_masked x r) end)
val () = register "lin_msum" (fn ts =>
  let val (w, ts) = int ts val (os, ts) = list (pair ints (list ints)) ts val (j, ts) = int ts
  in done ts; wlist wint (T.conf_lin_msum w os j) end)
val () = register "lin_accepts" (fn ts =>
  let val (n, ts) = int ts val (b, ts) = list order ts
  in done ts; wbool (T.conf_lin_accepts n b) end)
val () = register "lin_member_sum" (fn ts =>
  let
    val (dg, ts) = list (pair (pair int ints) int) ts
    val (pv, ts) = list (pair (pair int (pair int int)) ints) ts
    val (dc, ts) = list (pair int int) ts
    val (w, ts) = int ts
    val (j, ts) = int ts
    val (b, ts) = list order ts
  in done ts; wlist wint (T.conf_lin_member_sum dg pv dc w j b) end)
end

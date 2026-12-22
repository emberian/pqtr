(* requires: conf_frel *)
(* Driver for Conf_Frel: the clearing price, the fills and the bisection of function release.
   A block is "<limit> <quantity> <1 if it sells>"; a book is a list of blocks. *)
local
  open Conf
  structure F = Conf_Frel
  fun block ts =
    let val (l, ts) = int ts val (q, ts) = int ts val (s, ts) = bool ts in ((l, (q, s)), ts) end
  val book = list block
in
val () = register "frel_price" (fn ts =>
  let val (b, ts) = book ts in done ts; wint (F.conf_price b) end)
val () = register "frel_excess" (fn ts =>
  let val (b, ts) = book ts val (p, ts) = int ts in done ts; wint (F.conf_excess b p) end)
(* frel_fills <price> <left> <book> -> one fill per block *)
val () = register "frel_fills" (fn ts =>
  let val (p, ts) = int ts val (l, ts) = int ts val (b, ts) = book ts
  in done ts; wlist wint (F.conf_fills p l b) end)
(* frel_clear <book> -> the price, then the fills at it *)
val () = register "frel_clear" (fn ts =>
  let val (b, ts) = book ts val (p, fs) = F.conf_clear b
  in done ts; words [wint p, wlist wint fs] end)
(* frel_bisect <bits> <book> -> the (level, sign) steps, then the result *)
val () = register "frel_bisect" (fn ts =>
  let val (k, ts) = int ts val (b, ts) = book ts val (run, p) = F.conf_bisect k b
  in done ts; words [wlist (wpair wint wbool) run, wint p] end)
end

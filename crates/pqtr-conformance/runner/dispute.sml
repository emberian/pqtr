(* requires: conf_dispute *)
(* Driver for Conf_Dispute: who is blamed and who is silent after a published dispute of
   pqtr-mpc, and the inbox the resolver replays a party on.

   Rounds are the code's round codes, bodies and posts are lists of integers (the test numbers
   distinct ones), and a message is
     <imsg> = round from to <list body> sig
   The tables and the chain, in the order of Conf_Dispute.c_chain:
     <ps> = list of participants
     <ex> = list of (round from to)              the expected messages
     <rl> = list of (a b)                        the relayed links
     <vs> = list of <imsg>                       the readable messages
     <tb> = list of (p <list ((round to) <list body>)> <list (round <list post>)>)
     <chain> = <po> <ml> <ro> <rel> <cl> <an> <rv> <jk>
       po  list of ((round p) <list post>)      first well-formed post of a public round
       ml  list of (round p)                     a first post that is not well formed
       ro  list of ((round p) c)                 post of a point-to-point round, c = 1 for a signed root
       rel list of ((round p) <list imsg>)       relays posted in that round
       cl  list of ((round p) <list int>)        the list of the complaint post after that round
       an  list of ((round p) <list imsg>)       relays posted in the answer round after it
       rv  list of (p seed <list imsg>)          dispute reveals
       jk  list of p                             dispute posts that are not reveals *)
local
  open Conf
  structure T = Conf_Dispute
  val ints = list int
  fun imsg ts =
    let
      val (r, ts) = int ts val (a, ts) = int ts val (b, ts) = int ts
      val (body, ts) = ints ts val (sg, ts) = int ts
    in ((r, (a, (b, (body, sg)))), ts) end
  val key = pair int int
  fun chain ts =
    let
      val (po, ts) = list (pair key ints) ts
      val (ml, ts) = list key ts
      val (ro, ts) = list (pair key int) ts
      val (rel, ts) = list (pair key (list imsg)) ts
      val (cl, ts) = list (pair key ints) ts
      val (an, ts) = list (pair key (list imsg)) ts
      val (rv, ts) = list (pair int (pair int (list imsg))) ts
      val (jk, ts) = ints ts
    in (T.c_chain po ml ro rel cl an rv jk, ts) end
  fun tables ts =
    let
      val (ps, ts) = ints ts
      val (ex, ts) = list (pair int (pair int int)) ts
      val (rl, ts) = list key ts
      val (vs, ts) = list imsg ts
    in ((ps, ex, rl, vs), ts) end
  val tb = list (pair int (pair (list (pair key ints)) (list (pair int ints))))
in
(* <ps> <ex> <rl> <vs> <tb> <chain> -> <list blamed> <list silent> *)
val () = register "dispute_judge" (fn ts =>
  let
    val ((ps, ex, rl, vs), ts) = tables ts
    val (t, ts) = tb ts
    val (c, ts) = chain ts
    val (blamed, silent) = T.conf_dispute ps ex rl vs t c
  in done ts; words [wlist wint blamed, wlist wint silent] end)
(* <ps> <ex> <rl> <vs> <chain> <p> -> list of (round from <list body>) *)
val () = register "dispute_rinbox" (fn ts =>
  let
    val ((ps, ex, rl, vs), ts) = tables ts
    val (c, ts) = chain ts
    val (p, ts) = int ts
  in
    done ts;
    wlist (fn (r, (a, b)) => words [wint r, wint a, wlist wint b]) (T.conf_rinbox ps ex rl vs c p)
  end)
end

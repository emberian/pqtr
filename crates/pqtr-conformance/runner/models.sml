(* requires: conf_models *)
(* Driver for Conf_Models: one height of Tendermint as Algorithm 1 (astep), as the weighted model
   (wtstep) and as the CometBFT model (cstep). States live in tables here; a request names one by
   the handle its "new" returned. A configuration is
     <list of voting powers> <F> <list of the proposer of each round> <list of invalid values>
   and <opt x> is "0" or "1 x".

   Events of Algorithm 1, a tag and its arguments:
     start p v | dprop p q r v <opt vr> | dpv p q r <opt x> | dpc p q r <opt x> | r22 p v
     | r28 p v vr | r34 p | r36 p v <opt vr> | r44 p | r47 p | r49 p r v <opt vr> | r55 p r gv
     | top p r | topv p r | topc p r gv | cor p | bprop p r v <opt vr> | bpv p r <opt x>
     | bpc p r <opt x>
   Events of the weighted model:
     pv p v <opt vr> | pvn p | pc p v | pcn p | dec p r v | nr p r | cor p | bpv p r <opt x>
     | bpc p r <opt x>
   Events of the CometBFT model:
     pv p v | pvn p | unlock p vr <opt x> | pc p v | pcu p <opt x> | pcn p | dec p r v | nr p r
     | cor p | bpv p r <opt x> | bpc p r <opt x> *)
local
  open Conf
  structure T = Conf_Models
  type ast = (IntInf.int, unit) T.astate_ext
  type tst = (IntInf.int, unit) T.tstate_ext

  (* handle -> (step function, state) *)
  val astates = ref ([] : (int * ((ast -> IntInf.int T.aevent -> ast option) * ast ref)) list)
  val wstates = ref ([] : (int * ((tst -> IntInf.int T.event -> tst option) * tst ref)) list)
  val cstates = ref ([] : (int * ((tst -> IntInf.int T.cevent -> tst option) * tst ref)) list)
  val next = ref 0
  fun fresh () = let val h = !next in next := h + 1; h end
  fun find tbl ts =
    let val (h, ts) = small ts in
      case List.find (fn (k, _) => k = h) (!tbl) of
        SOME (_, x) => (x, ts)
      | NONE => raise Bad ("no state " ^ Int.toString h)
    end

  fun config ts =
    let
      val (ws, ts) = list int ts
      val (f, ts) = int ts
      val (pr, ts) = list int ts
      val (bad, ts) = list int ts
    in ((ws, f, pr, bad), ts) end

  val oint = option int
  fun aevent ts =
    case tok ts of
      ("start", ts) => let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_ae_start p v, ts) end
    | ("dprop", ts) =>
        let val (p, ts) = int ts val (q, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts
            val (vr, ts) = oint ts
        in (T.conf_ae_dprop p q r v vr, ts) end
    | ("dpv", ts) =>
        let val (p, ts) = int ts val (q, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ae_dpv p q r x, ts) end
    | ("dpc", ts) =>
        let val (p, ts) = int ts val (q, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ae_dpc p q r x, ts) end
    | ("r22", ts) => let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_ae_r22 p v, ts) end
    | ("r28", ts) =>
        let val (p, ts) = int ts val (v, ts) = int ts val (vr, ts) = int ts
        in (T.conf_ae_r28 p v vr, ts) end
    | ("r34", ts) => let val (p, ts) = int ts in (T.conf_ae_r34 p, ts) end
    | ("r36", ts) =>
        let val (p, ts) = int ts val (v, ts) = int ts val (vr, ts) = oint ts
        in (T.conf_ae_r36 p v vr, ts) end
    | ("r44", ts) => let val (p, ts) = int ts in (T.conf_ae_r44 p, ts) end
    | ("r47", ts) => let val (p, ts) = int ts in (T.conf_ae_r47 p, ts) end
    | ("r49", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts val (vr, ts) = oint ts
        in (T.conf_ae_r49 p r v vr, ts) end
    | ("r55", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (gv, ts) = int ts
        in (T.conf_ae_r55 p r gv, ts) end
    | ("top", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts in (T.conf_ae_to_propose p r, ts) end
    | ("topv", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts in (T.conf_ae_to_prevote p r, ts) end
    | ("topc", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (gv, ts) = int ts
        in (T.conf_ae_to_precommit p r gv, ts) end
    | ("cor", ts) => let val (p, ts) = int ts in (T.conf_ae_corrupt p, ts) end
    | ("bprop", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts val (vr, ts) = oint ts
        in (T.conf_ae_byz_prop p r v vr, ts) end
    | ("bpv", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ae_byz_pv p r x, ts) end
    | ("bpc", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ae_byz_pc p r x, ts) end
    | (t, _) => raise Bad ("not an event of Algorithm 1: " ^ t)

  fun wevent ts =
    case tok ts of
      ("pv", ts) =>
        let val (p, ts) = int ts val (v, ts) = int ts val (vr, ts) = oint ts
        in (T.conf_we_prevote p v vr, ts) end
    | ("pvn", ts) => let val (p, ts) = int ts in (T.conf_we_prevote_nil p, ts) end
    | ("pc", ts) => let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_we_precommit p v, ts) end
    | ("pcn", ts) => let val (p, ts) = int ts in (T.conf_we_precommit_nil p, ts) end
    | ("dec", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts
        in (T.conf_we_decide p r v, ts) end
    | ("nr", ts) => let val (p, ts) = int ts val (r, ts) = int ts in (T.conf_we_next_round p r, ts) end
    | ("cor", ts) => let val (p, ts) = int ts in (T.conf_we_corrupt p, ts) end
    | ("bpv", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_we_byz_prevote p r x, ts) end
    | ("bpc", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_we_byz_precommit p r x, ts) end
    | (t, _) => raise Bad ("not an event of the weighted model: " ^ t)

  fun cevent ts =
    case tok ts of
      ("pv", ts) => let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_ce_prevote p v, ts) end
    | ("pvn", ts) => let val (p, ts) = int ts in (T.conf_ce_prevote_nil p, ts) end
    | ("unlock", ts) =>
        let val (p, ts) = int ts val (vr, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ce_unlock p vr x, ts) end
    | ("pc", ts) => let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_ce_precommit p v, ts) end
    | ("pcu", ts) =>
        let val (p, ts) = int ts val (x, ts) = oint ts in (T.conf_ce_precommit_unlock p x, ts) end
    | ("pcn", ts) => let val (p, ts) = int ts in (T.conf_ce_precommit_nil p, ts) end
    | ("dec", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts
        in (T.conf_ce_decide p r v, ts) end
    | ("nr", ts) => let val (p, ts) = int ts val (r, ts) = int ts in (T.conf_ce_next_round p r, ts) end
    | ("cor", ts) => let val (p, ts) = int ts in (T.conf_ce_corrupt p, ts) end
    | ("bpv", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ce_byz_prevote p r x, ts) end
    | ("bpc", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (x, ts) = oint ts
        in (T.conf_ce_byz_precommit p r x, ts) end
    | (t, _) => raise Bad ("not an event of the CometBFT model: " ^ t)

  (* <handle> <event>: "1" and the state moves, or "0" and it stays *)
  fun step tbl rd commit ts =
    let
      val ((f, s), ts) = find tbl ts
      val (e, ts) = rd ts
    in
      done ts;
      case f (!s) e of
        NONE => "0"
      | SOME s' => (if commit then s := s' else (); "1")
    end
  (* <handle> <list of events> -> for each, whether the state accepts it (nothing moves) *)
  fun try_all tbl rd ts =
    let
      val ((f, s), ts) = find tbl ts
      val (es, ts) = list rd ts
    in
      done ts;
      wlist (fn e => wbool (Option.isSome (f (!s) e))) es
    end
  val wopt = woption wint
  fun wtriple (a, (b, c)) = words [wint a, wint b, wopt c]
  fun wpair2 (a, b) = words [wint a, wint b]
in
val () = register "ma_new" (fn ts =>
  let val ((ws, f, pr, bad), ts) = config ts val h = fresh () in
    done ts;
    astates := (h, (T.conf_a_step ws f pr bad, ref T.conf_a_init)) :: !astates;
    wsmall h
  end)
val () = register "ma_step" (step astates aevent true)
val () = register "ma_try" (step astates aevent false)
val () = register "ma_try_all" (try_all astates aevent)
(* <handle> <p> -> started round step <opt lockedV> <opt lockedR> <opt validV> <opt validR>
   <opt (round value)> <list (r v <opt vr>)> <list (q r <opt x)> <list (q r <opt x)>
   <list (timer round)> <list (rule round)>: the variables, the proposals, prevotes and
   precommits received, the timers and the first-time records *)
val () = register "ma_proc" (fn ts =>
  let
    val ((_, s), ts) = find astates ts
    val (p, ts) = int ts
    val (st, (r, (sp, (lv, (lr, (vv, (vr, d))))))) = T.conf_a_vars (!s) p
  in
    done ts;
    words [wbool st, wint r, wint sp, wopt lv, wopt lr, wopt vv, wopt vr,
           woption wpair2 d,
           wlist wtriple (T.conf_a_props (!s) p),
           wlist wtriple (T.conf_a_pv (!s) p),
           wlist wtriple (T.conf_a_pc (!s) p),
           wlist wpair2 (T.conf_a_timers (!s) p),
           wlist wpair2 (T.conf_a_once (!s) p)]
  end)
val () = register "ma_corrupted" (fn ts =>
  let val ((_, s), ts) = find astates ts val (p, ts) = int ts
  in done ts; wbool (T.conf_a_corrupted (!s) p) end)
(* <kind w|c> <configuration> <strict> -> handle; the proposer and invalid lists are not used *)
val () = register "mt_new" (fn ts =>
  let
    val (k, ts) = tok ts
    val ((ws, f, _, _), ts) = config ts
    val (strict, ts) = bool ts
    val h = fresh ()
  in
    done ts;
    (case k of
      "w" => wstates := (h, (T.conf_w_step ws f strict, ref T.conf_t_init)) :: !wstates
    | "c" => cstates := (h, (T.conf_c_step ws f strict, ref T.conf_t_init)) :: !cstates
    | _ => raise Bad ("not a model: " ^ k));
    wsmall h
  end)
val () = register "mw_step" (step wstates wevent true)
val () = register "mw_try_all" (try_all wstates wevent)
val () = register "mc_step" (step cstates cevent true)
val () = register "mc_try_all" (try_all cstates cevent)
(* <handle> <p> -> round step <opt lockedV> <opt lockedR> <opt (round value)> *)
fun tproc tbl ts =
  let
    val ((_, s), ts) = find tbl ts
    val (p, ts) = int ts
    val (r, (sp, (lv, (lr, d)))) = T.conf_t_vars (!s) p
  in done ts; words [wint r, wint sp, wopt lv, wopt lr, woption wpair2 d] end
val () = register "mw_proc" (tproc wstates)
val () = register "mc_proc" (tproc cstates)
end

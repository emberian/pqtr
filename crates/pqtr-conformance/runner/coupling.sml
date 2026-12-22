(* requires: conf_coupling *)
(* Driver for Conf_Coupling: the Tendermint step function with the history of honest
   precommits. States live in a table here; a request names one by the handle tm_new returned.

   An event is a tag and its arguments:
     pv p v <opt vr> | pvn p | pc p v | pcn p | dec p r v | nr p r | cor p
     | bpv p r <opt v> | bpc p r <opt v>
   where <opt x> is "0" or "1 x". *)
local
  open Conf
  structure T = Conf_Coupling
  type cstate = (IntInf.int, unit) T.tstate_ext * (T.nat * (T.nat * IntInf.int)) T.set
  val states = ref ([] : (int * (cstate ref)) list)
  val next = ref 0
  fun state ts =
    let val (h, ts) = small ts in
      case List.find (fn (k, _) => k = h) (!states) of
        SOME (_, s) => (s, ts)
      | NONE => raise Bad ("no state " ^ Int.toString h)
    end
  fun event ts =
    case tok ts of
      ("pv", ts) =>
        let val (p, ts) = int ts val (v, ts) = int ts val (vr, ts) = option int ts
        in (T.conf_ev_prevote p v vr, ts) end
    | ("pvn", ts) => let val (p, ts) = int ts in (T.conf_ev_prevote_nil p, ts) end
    | ("pc", ts) =>
        let val (p, ts) = int ts val (v, ts) = int ts in (T.conf_ev_precommit p v, ts) end
    | ("pcn", ts) => let val (p, ts) = int ts in (T.conf_ev_precommit_nil p, ts) end
    | ("dec", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts
        in (T.conf_ev_decide p r v, ts) end
    | ("nr", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts in (T.conf_ev_next_round p r, ts) end
    | ("cor", ts) => let val (p, ts) = int ts in (T.conf_ev_corrupt p, ts) end
    | ("bpv", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = option int ts
        in (T.conf_ev_byz_prevote p r v, ts) end
    | ("bpc", ts) =>
        let val (p, ts) = int ts val (r, ts) = int ts val (v, ts) = option int ts
        in (T.conf_ev_byz_precommit p r v, ts) end
    | (t, _) => raise Bad ("not an event: " ^ t)
  (* <handle> <f> <strict> <event>: "1" and the state moves, or "0" and it stays *)
  fun step commit ts =
    let
      val (s, ts) = state ts
      val (f, ts) = int ts
      val (strict, ts) = bool ts
      val (e, ts) = event ts
    in
      done ts;
      case T.conf_tm_step f strict (!s) e of
        NONE => "0"
      | SOME s' => (if commit then s := s' else (); "1")
    end
  (* run a list of events from the state; stops at the first refused one *)
  fun run s f strict es =
    let
      fun go _ [] = NONE
        | go k (e :: es) =
            (case T.conf_tm_step f strict (!s) e of
              NONE => SOME k
            | SOME s' => (s := s'; go (k + 1) es))
    in go 0 es end
  fun drop_nth _ [] = []
    | drop_nth 0 (_ :: xs) = xs
    | drop_nth k (x :: xs) = x :: drop_nth (k - 1) xs
  fun q4 f ts =
    let
      val (s, ts) = state ts
      val (a, ts) = int ts val (b, ts) = int ts val (c, ts) = int ts val (d, ts) = int ts
    in done ts; wbool (f (!s) a b c d) end
in
val () = register "tm_new" (fn ts =>
  let val h = !next in
    done ts; next := h + 1; states := (h, ref T.conf_tm_init) :: !states; wsmall h
  end)
val () = register "tm_step" (step true)
val () = register "tm_try" (step false)
(* <handle> <p> -> round step <opt locked value> <opt locked round> <opt (round value)> *)
val () = register "tm_pstate" (fn ts =>
  let
    val (s, ts) = state ts
    val (p, ts) = int ts
    val (r, (st, (lv, (lr, d)))) = T.conf_tm_pstate (!s) p
  in
    done ts;
    words [wint r, wint st, woption wint lv, woption wint lr, woption (wpair wint wint) d]
  end)
val () = register "tm_corrupted" (fn ts =>
  let val (s, ts) = state ts val (p, ts) = int ts
  in done ts; wbool (T.conf_tm_corrupted (!s) p) end)
(* <handle> <round> <opt value> -> how many parties have sent that vote *)
val () = register "tm_prevoters" (fn ts =>
  let val (s, ts) = state ts val (r, ts) = int ts val (v, ts) = option int ts
  in done ts; wint (T.conf_tm_prevoters (!s) r v) end)
val () = register "tm_precommitters" (fn ts =>
  let val (s, ts) = state ts val (r, ts) = int ts val (v, ts) = option int ts
  in done ts; wint (T.conf_tm_precommitters (!s) r v) end)
(* <handle> <j> <r> -> seat j has released its seed of round r *)
val () = register "rk_seed_out" (fn ts =>
  let val (s, ts) = state ts val (j, ts) = int ts val (r, ts) = int ts
  in done ts; wbool (T.conf_rk_seed_out (!s) j r) end)
(* <handle> <j> <i> <r> <v>: (j, (i, r, v)) in rk_shared / rk_lvoted;
   <handle> <p> <i> <r> <v>: (i, r, v) in rk_decided p *)
val () = register "rk_shared" (q4 T.conf_rk_shared)
val () = register "rk_lvoted" (q4 T.conf_rk_lvoted)
val () = register "rk_decided" (q4 T.conf_rk_decided)
(* the six-round execution of the model theory (values 0 and 1), from the state:
   <handle> <f> <strict> <opt k>, with k the index of one event to leave out.
   -> "1", or "0" and the index of the first refused event *)
val () = register "tm_six" (fn ts =>
  let
    val (s, ts) = state ts
    val (f, ts) = int ts
    val (strict, ts) = bool ts
    val (k, ts) = option small ts
    val es = case k of NONE => T.conf_six_rounds | SOME k => drop_nth k T.conf_six_rounds
  in
    done ts;
    case run s f strict es of NONE => "1" | SOME k => words ["0", wsmall k]
  end)
(* <handle> <f> <i> <r> <v> -> how many seats' shares of dealer i's layer for (r, v) the
   adversary holds: corrupt seats and seats whose seed of round r is out *)
val () = register "rk_exposed" (fn ts =>
  let
    val (s, ts) = state ts
    val (f, ts) = int ts val (i, ts) = int ts val (r, ts) = int ts val (v, ts) = int ts
  in done ts; wint (T.conf_rk_exposed f (!s) i r v) end)
(* <f> <list of (seat round value)> <round> <value>: may a party decide (round, value) when
   exactly these precommits have been sent? *)
val () = register "cert_decides" (fn ts =>
  let
    val (f, ts) = int ts
    val (m, ts) = list (pair int (pair int int)) ts
    val (r, ts) = int ts
    val (v, ts) = int ts
  in done ts; wbool (T.conf_cert_decides f m r v) end)
val () = register "tm_six_len" (fn ts => (done ts; wsmall (length T.conf_six_rounds)))
end

(* requires: conf_release *)
(* Driver for Conf_Release: the release function of Release_Decoder.thy. *)
local
  open Conf
  structure R = Conf_Release
in
(* decode_columns4 <located set> <points> <k> <columns of 4 coordinates> <targets>
   -> 0, or 1 <values at the targets, per coordinate> <columns that disagree> *)
val () = register "decode_columns4" (fn ts =>
  let
    val (l, ts) = list int ts
    val (xs, ts) = list int ts
    val (k, ts) = int ts
    val (cols, ts) = list (list int) ts
    val (tg, ts) = list int ts
  in
    done ts;
    case R.conf_decode_columns4 l xs k cols tg of
      NONE => "0"
    | SOME (vals, bad) => words ["1", wlist (wlist wint) vals, wlist wint bad]
  end)
(* release_unpacked <located set> <n> <f> <optional key vector> <votes: index, 802 elements>
   -> 0 <error code>, or 1 <decoded vector> <validators that disagree> <agreeing votes>
   error codes: 1 Insufficient, 2 InvalidShare, 3 Duplicate, 4 Uncorrectable, 5 InvalidKey *)
val () = register "release_unpacked" (fn ts =>
  let
    val (l, ts) = list int ts
    val (n, ts) = int ts
    val (f, ts) = int ts
    val (key, ts) = option (list int) ts
    val (votes, ts) = list (pair int (list int)) ts
  in
    done ts;
    case R.conf_release_unpacked l n f key votes of
      (e, (v, (bad, a))) =>
        if e = 0 then words ["1", wlist wint v, wlist wint bad, wint a] else words ["0", wint e]
  end)
val () = register "vote_check" (fn ts =>
  let val (n, ts) = int ts val (idx, ts) = list int ts
  in done ts; woption wint (R.conf_vote_check n idx) end)
val () = register "gs_params" (fn ts =>
  let val (m, ts) = int ts val (d, ts) = int ts val (a, ts) = int ts val (cap, ts) = int ts
  in done ts; woption wint (R.conf_gs_params m d a cap) end)
val () = register "smallest_agreement" (fn ts =>
  let val (m, ts) = int ts val (d, ts) = int ts val (fl, ts) = int ts val (s, ts) = int ts
  in done ts; woption wint (R.conf_smallest_agreement m d fl s) end)
val () = register "release_stages" (fn ts =>
  let val (m, ts) = int ts val (d, ts) = int ts val (fl, ts) = int ts
  in done ts; wlist (wpair wint wint) (R.conf_release_stages m d fl) end)
val () = register "release_floor" (fn ts =>
  let val (m, ts) = int ts val (f, ts) = int ts val (d, ts) = int ts
  in done ts; wint (R.conf_release_floor m f d) end)
end

(* The request loop of the conformance runner and the token helpers the drivers share.

   Protocol: one request per line, one reply per line. A request is a command name followed by
   whitespace-separated tokens; integers are decimal with an optional leading "-"; a list is
   its length followed by its elements. A reply is "ok" followed by tokens in the same
   encoding, or "err" followed by a message. *)

structure Conf = struct

exception Bad of string

type toks = string list

val table : (string * (toks -> string)) list ref = ref []
fun register name (f : toks -> string) = table := (name, f) :: !table

(* readers: each takes the remaining tokens and returns a value and the rest *)
fun tok ([] : toks) = raise Bad "missing token"
  | tok (t :: ts) = (t, ts)

fun int ts =
  let
    val (t, ts) = tok ts
    val t' = if String.isPrefix "-" t then "~" ^ String.extract (t, 1, NONE) else t
  in
    case IntInf.fromString t' of
      SOME i => (i, ts)
    | NONE => raise Bad ("not an integer: " ^ t)
  end

fun small ts = let val (i, ts) = int ts in (IntInf.toInt i, ts) end

fun bool ts =
  case tok ts of
    ("0", ts) => (false, ts)
  | ("1", ts) => (true, ts)
  | (t, _) => raise Bad ("not a boolean: " ^ t)

fun times 0 _ ts = ([], ts)
  | times n rd ts =
      let val (x, ts) = rd ts val (xs, ts) = times (n - 1) rd ts in (x :: xs, ts) end

fun list rd ts = let val (n, ts) = small ts in times n rd ts end

fun option rd ts =
  case bool ts of
    (false, ts) => (NONE, ts)
  | (true, ts) => let val (x, ts) = rd ts in (SOME x, ts) end

fun pair rd1 rd2 ts =
  let val (x, ts) = rd1 ts val (y, ts) = rd2 ts in ((x, y), ts) end

fun done ([] : toks) = ()
  | done (t :: _) = raise Bad ("unexpected token: " ^ t)

(* writers *)
fun wint (i : IntInf.int) = if i < 0 then "-" ^ IntInf.toString (~ i) else IntInf.toString i
fun wsmall (i : int) = wint (IntInf.fromInt i)
fun wbool b = if b then "1" else "0"
fun words ws = String.concatWith " " (List.filter (fn w => w <> "") ws)
fun wlist w xs = words (wsmall (length xs) :: map w xs)
fun woption _ NONE = "0"
  | woption w (SOME x) = words ["1", w x]
fun wpair w1 w2 (x, y) = words [w1 x, w2 y]

fun reply line =
  case String.tokens Char.isSpace line of
    [] => "err empty request"
  | cmd :: args =>
      (case List.find (fn (n, _) => n = cmd) (!table) of
        NONE => "err unknown command " ^ cmd
      | SOME (_, f) =>
          (words ["ok", f args]
            handle Bad m => "err " ^ m
                 | e => "err exception " ^ General.exnMessage e))

fun loop () =
  case TextIO.inputLine TextIO.stdIn of
    NONE => ()
  | SOME line =>
      (TextIO.output (TextIO.stdOut, reply line ^ "\n");
       TextIO.flushOut TextIO.stdOut;
       loop ())

val () = register "ping" (fn ts => (done ts; "pong"))
val () = register "commands" (fn ts => (done ts; words (map #1 (!table))))

end

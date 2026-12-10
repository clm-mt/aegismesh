---- MODULE WitnessQuorum_TTrace_1796845300 ----
EXTENDS Sequences, TLCExt, WitnessQuorum_TEConstants, Toolbox, Naturals, TLC, WitnessQuorum

_expression ==
    LET WitnessQuorum_TEExpression == INSTANCE WitnessQuorum_TEExpression
    IN WitnessQuorum_TEExpression!expression
----

_trace ==
    LET WitnessQuorum_TETrace == INSTANCE WitnessQuorum_TETrace
    IN WitnessQuorum_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        signed = ((w1 :> {"A"} @@ w2 :> {"B"} @@ w3 :> {"A", "B"} @@ w4 :> {"A", "B"}))
    )
----

_init ==
    /\ signed = _TETrace[1].signed
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ signed  = _TETrace[i].signed
        /\ signed' = _TETrace[j].signed

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("WitnessQuorum_TTrace_1796845300.json", _TETrace)

=============================================================================

 Note that you can extract this module `WitnessQuorum_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `WitnessQuorum_TEExpression.tla` file takes precedence 
  over the module `WitnessQuorum_TEExpression` below).

---- MODULE WitnessQuorum_TEExpression ----
EXTENDS Sequences, TLCExt, WitnessQuorum_TEConstants, Toolbox, Naturals, TLC, WitnessQuorum

expression == 
    [
        \* To hide variables of the `WitnessQuorum` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        signed |-> signed
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_signedUnchanged |-> signed = signed'
        
        \* Format the `signed` variable as Json value.
        \* ,_signedJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(signed)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_signedModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].signed # _TETrace[s-1].signed
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE WitnessQuorum_TETrace ----
\*EXTENDS IOUtils, WitnessQuorum_TEConstants, TLC, WitnessQuorum
\*
\*trace == IODeserialize("WitnessQuorum_TTrace_1796845300.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE WitnessQuorum_TETrace ----
EXTENDS WitnessQuorum_TEConstants, TLC, WitnessQuorum

trace == 
    <<
    ([signed |-> (w1 :> {} @@ w2 :> {} @@ w3 :> {} @@ w4 :> {})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {} @@ w3 :> {} @@ w4 :> {})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {} @@ w3 :> {"A"} @@ w4 :> {})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {} @@ w3 :> {"A"} @@ w4 :> {"A"})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {"B"} @@ w3 :> {"A"} @@ w4 :> {"A"})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {"B"} @@ w3 :> {"A", "B"} @@ w4 :> {"A"})]),
    ([signed |-> (w1 :> {"A"} @@ w2 :> {"B"} @@ w3 :> {"A", "B"} @@ w4 :> {"A", "B"})])
    >>
----


=============================================================================

---- MODULE WitnessQuorum_TEConstants ----
EXTENDS WitnessQuorum

CONSTANTS w1, w2, w3, w4

=============================================================================

---- CONFIG WitnessQuorum_TTrace_1796845300 ----
CONSTANTS
    Witnesses = { w1 , w2 , w3 , w4 }
    Byzantine = { w3 , w4 }
    Quorum = 3
    w4 = w4
    w1 = w1
    w2 = w2
    w3 = w3

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Wed Dec 09 20:41:42 CET 2026
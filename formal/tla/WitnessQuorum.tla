---------------------------- MODULE WitnessQuorum ----------------------------
(* Split-view safety of KeyWitness witness cosigning (ADR-0006).
   A malicious log proposes two conflicting checkpoints A and B at the same size.
   Honest witnesses cosign at most one value per size (they only extend their own
   replica); Byzantine witnesses cosign anything. Clients accept a value with
   >= Quorum cosignatures. Safety: never both values accepted. *)
EXTENDS FiniteSets, Naturals
CONSTANTS Witnesses, Byzantine, Quorum
Values == {"A", "B"}
VARIABLES signed   \* signed[w] = set of values witness w has cosigned

Init == signed = [w \in Witnesses |-> {}]

HonestSign(w, v) ==
  /\ w \notin Byzantine
  /\ signed[w] = {}
  /\ signed' = [signed EXCEPT ![w] = {v}]

ByzSign(w, v) ==
  /\ w \in Byzantine
  /\ v \notin signed[w]
  /\ signed' = [signed EXCEPT ![w] = @ \cup {v}]

Next == \E w \in Witnesses, v \in Values : HonestSign(w, v) \/ ByzSign(w, v)

Accepted(v) == Cardinality({w \in Witnesses : v \in signed[w]}) >= Quorum
NoSplitView == ~(Accepted("A") /\ Accepted("B"))
TypeOK == signed \in [Witnesses -> SUBSET Values]
Spec == Init /\ [][Next]_signed
=============================================================================

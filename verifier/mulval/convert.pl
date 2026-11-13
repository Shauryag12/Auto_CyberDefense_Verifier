% Turn MulVAL's interaction_rule/2 terms into plain tabled clauses for SWI.
:- initialization(main, main).
main :-
    current_prolog_flag(argv, [In, Out]),
    read_file_to_terms(In, Terms, []),
    open(Out, write, S),
    format(S, "% Generated from MulVAL's kb/interaction_rules.P (GPL-3.0, Ou and Zhang).~n", []),
    format(S, "% Each interaction_rule(Head :- Body, Desc) becomes a plain clause.~n~n", []),
    findall(N/A, member((:- table(N/A)), Terms), Tabled),
    forall(member(primitive(P), Terms),
           ( functor(P, N, A),
             ( memberchk(N/A, Tabled) -> true
             ; format(S, ":- dynamic(~q/~q).~n:- discontiguous(~q/~q).~n", [N, A, N, A]) ) )),
    forall(member(T, Tabled), format(S, ":- table(~q).~n:- discontiguous(~q).~n", [T, T])),
    format(S, "~nadvances(_, _).~n~n", []),
    forall(member(interaction_rule((H :- B), _), Terms), portray_clause(S, (H :- B))),
    close(S).

% ==================================================================
%  LIVRABLE 1 - Moteur Or-BAC
%  Reference : article AI-OrBAC v12, section 2 "The Or-BAC Model" (p. 3)
%
%  Politique (policies/*.lp) : employ/3, use/3, consider/3, permission/5
%  Demande (fournie par engine.py) :
%     request(Id, Org, Sujet, Action, Objet)
%     define(Org, Sujet, Objet, Action, Contexte)  -- contextes vrais
% ==================================================================
#defined request/5.
#defined define/5.

% ---- Axiome Or-BAC (article, section 2) ------------------------------
%  Permission(org,r,v,a,c) & Employ(org,s,r) & Use(org,o,v)
%  & Consider(org,alpha,a) & Define(org,s,o,alpha,c) -> Is_permitted(s,o,alpha)
is_permitted(Org, S, O, Act) :-
    permission(Org, R, V, A, C),
    employ(Org, S, R),
    use(Org, O, V),
    consider(Org, Act, A),
    define(Org, S, O, Act, C).

% ---- Decision : refus par defaut (hypothese du monde clos) -------------
permit(Id) :- request(Id, Org, S, Act, O), is_permitted(Org, S, O, Act).
deny(Id)   :- request(Id, _, _, _, _), not permit(Id).

% ---- Raison du refus (tracabilite) : exactement une par refus ---------
%  Ordre fixe : sujet_sans_role -> pas_de_permission -> contexte_faux
has_role(Org, S)  :- employ(Org, S, _).
perm_hors_ctx(Id) :- request(Id, Org, S, Act, O),
                     permission(Org, R, V, A, _), employ(Org, S, R),
                     use(Org, O, V), consider(Org, Act, A).

reason(Id, sujet_sans_role)   :- deny(Id), request(Id, Org, S, _, _), not has_role(Org, S).
reason(Id, pas_de_permission) :- deny(Id), request(Id, Org, S, _, _), has_role(Org, S),
                                 not perm_hors_ctx(Id).
reason(Id, contexte_faux)     :- deny(Id), perm_hors_ctx(Id).

#show permit/1.
#show deny/1.
#show reason/2.

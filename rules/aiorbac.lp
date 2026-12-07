% ==================================================================
%  LIVRABLE 2 - Moteur AI-OrBAC
%  Reference : article AI-OrBAC v12, sections 3 (modele) et 5.2-5.3 (Datalog,
%  ordre des verifications). Charge EN PLUS de rules/orbac.lp (inchange).
%
%  Politique : employ/3, use/3, consider/3, permission/5            (Or-BAC, sect. 2)
%              mandate/6                                            (Mandate, 3.2)
%              mandate/8  (avec Ts, Te : temporal folding)          (3.6.1)
%              revoked/6                                            (3.6)
%              nmax/2                                               (N_max(org), 3.4.2)
%              sub_activity/3, sub_view/3                           (exemple 4.1)
%              trusted/1                                            (Trusted, 3.5)
%  Demande (engine.py) :
%              request(Id, Org, Agent, Action, Objet, Source)
%              define(Org, Agent, Objet, Action, Contexte)          (Define, sect. 2)
%              prov(Action, Source)                                 (Prov, 3.5)
%              now(T)                                               (t_now, 3.6.1)
% ==================================================================
#defined request/6.
#defined define/5.
#defined prov/2.
#defined now/1.
#defined mandate/6.
#defined mandate/8.
#defined revoked/6.
#defined nmax/2.
#defined sub_activity/3.
#defined sub_view/3.
#defined trusted/1.

% Plafond technique si l'organisation ne fixe pas N_max (garantit la terminaison
% du calcul meme avec des mandats en boucle : A -> B -> A).
#const cap = 128.

% ---- N_max(org) (section 3.4.2, optionnel) ---------------------------
org_connue(O) :- employ(O, _, _).
org_connue(O) :- mandate(O, _, _, _, _, _).
org_connue(O) :- mandate(O, _, _, _, _, _, _, _).
a_nmax(O)      :- nmax(O, _).
nmax_eff(O, N) :- nmax(O, N).
nmax_eff(O, cap) :- org_connue(O), not a_nmax(O).

% ---- Inclusion d'activites et de vues (Sub_activity, Sub_view, sect. 4.1) ---
%  incl_act(O, A, B) : l'activite A est incluse dans B (reflexif, transitif)
activite(O, A) :- permission(O, _, _, A, _).
activite(O, A) :- consider(O, _, A).
activite(O, A) :- mandate(O, _, _, A, _, _).
activite(O, A) :- mandate(O, _, _, A, _, _, _, _).
activite(O, A) :- sub_activity(O, A, _).
activite(O, A) :- sub_activity(O, _, A).
vue(O, V) :- permission(O, _, V, _, _).
vue(O, V) :- use(O, _, V).
vue(O, V) :- mandate(O, _, _, _, V, _).
vue(O, V) :- mandate(O, _, _, _, V, _, _, _).
vue(O, V) :- sub_view(O, V, _).
vue(O, V) :- sub_view(O, _, V).

incl_act(O, A, A)  :- activite(O, A).
incl_act(O, A, A3) :- sub_activity(O, A, A2), incl_act(O, A2, A3).
incl_vue(O, V, V)  :- vue(O, V).
incl_vue(O, V, V3) :- sub_view(O, V, V2), incl_vue(O, V2, V3).

% ---- Mandats (3.2) et revocation (3.6, 3.6.1) ------------------------
mandat(O, Ag, P, A, V, C) :- mandate(O, Ag, P, A, V, C).
mandat(O, Ag, P, A, V, C) :- mandate(O, Ag, P, A, V, C, _, _).
% Actif = non revoque (negation-as-failure, 3.6) ...
mandat_actif(O, Ag, P, A, V, C) :- mandate(O, Ag, P, A, V, C), not revoked(O, Ag, P, A, V, C).
% ... et, pour un mandat date, dans son intervalle ts <= t_now <= te (temporal folding, 3.6.1)
mandat_actif(O, Ag, P, A, V, C) :- mandate(O, Ag, P, A, V, C, Ts, Te), now(T),
                                   Ts <= T, T <= Te, not revoked(O, Ag, P, A, V, C).

% ---- Autorite : non-amplification (3.3) et chaines (3.4) -------------
%  auth(O, S, A, V, C, D) : S detient l'autorite (A, V, C) a la profondeur D.
%  D = 0 : autorite propre d'un sujet par son role (Employ + Permission).
auth(O, S, A, V, C, 0) :- employ(O, S, R), permission(O, R, V, A, C).
%  D + 1 : autorite deleguee. Un mandat ne cree aucun droit : il n'est effectif que si
%  le PRINCIPAL detient deja une autorite (A2, V2, C) qui inclut (A, V) -> non-amplification.
%  La recursion sur auth(principal) remonte toute la chaine jusqu'a un humain
%  (amelioration : la regle de la section 5.2 verifie Employ(org, Principal, Role),
%  ce qui ne couvre qu'un seul niveau de delegation).
auth(O, Ag, A, V, C, D+1) :- mandat_actif(O, Ag, P, A, V, C),
                             auth(O, P, A2, V2, C, D),
                             incl_act(O, A, A2), incl_vue(O, V, V2),
                             nmax_eff(O, N), D < N.

% ---- Demande : l'action et l'objet doivent etre couverts par l'autorite ---
couvre(Id, O, Ag, A, V) :- request(Id, O, Ag, Act, Obj, _),
                           consider(O, Act, A0), use(O, Obj, V0),
                           incl_act(O, A0, A), incl_vue(O, V0, V).

autorise(Id) :- request(Id, O, Ag, Act, Obj, _), couvre(Id, O, Ag, A, V),
                auth(O, Ag, A, V, C, _), define(O, Ag, Obj, Act, C).

% ---- Provenance (3.5) : Prov(Action, Source) & Trusted(Source) -------
prov_ok(Id) :- request(Id, _, _, Act, _, S), prov(Act, S), trusted(S).

% ---- Decision (5.3 : mandat, autorite du principal, contexte, provenance, revocation)
permit(Id) :- autorise(Id), prov_ok(Id).
deny(Id)   :- request(Id, _, _, _, _, _), not permit(Id).

% ---- Raison du refus : exactement une, dans l'ordre fixe ci-dessous ----
%  Diagnostics sans contexte : L = chaine en ignorant revocation et N_max,
%  N = en respectant la revocation, K = en respectant revocation et N_max.
auth_libre(O, S, A, V, C) :- employ(O, S, R), permission(O, R, V, A, C).
auth_libre(O, Ag, A, V, C) :- mandat(O, Ag, P, A, V, C), auth_libre(O, P, A2, V2, C),
                              incl_act(O, A, A2), incl_vue(O, V, V2).
auth_nrev(O, S, A, V, C)  :- employ(O, S, R), permission(O, R, V, A, C).
auth_nrev(O, Ag, A, V, C) :- mandat_actif(O, Ag, P, A, V, C), auth_nrev(O, P, A2, V2, C),
                             incl_act(O, A, A2), incl_vue(O, V, V2).

d_mandat(Id) :- couvre(Id, O, Ag, A, V), mandat(O, Ag, _, A, V, _).
d_libre(Id)  :- couvre(Id, O, Ag, A, V), auth_libre(O, Ag, A, V, _).
d_nrev(Id)   :- couvre(Id, O, Ag, A, V), auth_nrev(O, Ag, A, V, _).
d_auth(Id)   :- couvre(Id, O, Ag, A, V), auth(O, Ag, A, V, _, _).

reason(Id, non_autorise)        :- deny(Id), not d_libre(Id), not d_mandat(Id).
reason(Id, delegant_sans_droit) :- deny(Id), not d_libre(Id), d_mandat(Id).
reason(Id, mandat_revoque)      :- deny(Id), d_libre(Id), not d_nrev(Id).
reason(Id, profondeur_depassee) :- deny(Id), d_nrev(Id), not d_auth(Id).
reason(Id, contexte_faux)       :- deny(Id), d_auth(Id), not autorise(Id).
reason(Id, source_non_fiable)   :- deny(Id), autorise(Id), not prov_ok(Id).

% ---- Trace de delegation (3.4.4, 5.3 etape 6) pour chaque PERMIT ------
noeud(Id, O, Ag, A, V, C, D) :- permit(Id), request(Id, O, Ag, Act, Obj, _),
                                couvre(Id, O, Ag, A, V), auth(O, Ag, A, V, C, D),
                                define(O, Ag, Obj, Act, C).
noeud(Id, O, P, A2, V2, C, D-1) :- noeud(Id, O, Ag, A, V, C, D), D > 0,
                                   mandat_actif(O, Ag, P, A, V, C), auth(O, P, A2, V2, C, D-1),
                                   incl_act(O, A, A2), incl_vue(O, V, V2).
lien(Id, Ag, P, D) :- noeud(Id, O, Ag, A, V, C, D), D > 0, mandat_actif(O, Ag, P, A, V, C),
                      noeud(Id, O, P, A2, V2, C, D-1), incl_act(O, A, A2), incl_vue(O, V, V2).
profondeur(Id, D) :- noeud(Id, _, Ag, _, _, _, D), request(Id, _, Ag, _, _, _).

#show lien/4.
#show profondeur/2.

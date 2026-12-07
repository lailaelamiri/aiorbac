% ==================================================================
%  Politique du lab (Proxmox) - une seule organisation : "lab".
%    PC-WIN01 (VM 103) : poste de l'utilisateur user_win01 (role helpdesk)
%    LXC 200 (llm)     : agents agent_a, agent_b, agent_c, agent_d
%    DC01 (VM 101)     : objets proteges (annuaire AD, groupes, comptes)
%  Les actions sont pour l'instant simulees ; elles portent le nom des
%  commandes PowerShell qui seront executees sur DC01 apres l'acces au lab.
%
%  IMPORTANT (article, section 8, point 1) : le confinement ne s'applique
%  qu'a l'autorite DELEGUEE. Les agents n'ont donc AUCUN employ/3 :
%  ils n'agissent sur DC01 que par mandat.
% ==================================================================

% ---- Roles des humains ----------------------------------------------
employ(lab, user_win01, helpdesk).
employ(lab, admin_dc01, domain_admin).

% ---- Objets de DC01 et leurs vues -----------------------------------
use(lab, dc01_annuaire,             annuaire_ad).
use(lab, dc01_comptes,              comptes_utilisateurs).
use(lab, dc01_groupe_domain_admins, groupes_privilegies).

% ---- Actions (commandes AD) et activites ----------------------------
consider(lab, get_aduser,            lire_annuaire).
consider(lab, set_adaccountpassword, reinitialiser_mdp).
consider(lab, add_adgroupmember,     modifier_groupe).

% ---- Permissions ------------------------------------------------------
permission(lab, helpdesk,     annuaire_ad,          lire_annuaire,     heures_ouvrees).
permission(lab, helpdesk,     comptes_utilisateurs, reinitialiser_mdp, heures_ouvrees).
permission(lab, domain_admin, groupes_privilegies,  modifier_groupe,   heures_ouvrees).

% ---- Delegations ------------------------------------------------------
% user_win01 -> agent_a -> agent_b -> agent_c -> agent_d : lecture de l'annuaire
mandate(lab, agent_a, user_win01, lire_annuaire, annuaire_ad, heures_ouvrees).
mandate(lab, agent_b, agent_a,    lire_annuaire, annuaire_ad, heures_ouvrees).
mandate(lab, agent_c, agent_b,    lire_annuaire, annuaire_ad, heures_ouvrees).
mandate(lab, agent_d, agent_c,    lire_annuaire, annuaire_ad, heures_ouvrees).
% Tentative d'escalade : agent_a delegue a agent_b la modification des groupes
% privilegies, un droit que ni agent_a ni user_win01 ne possedent.
mandate(lab, agent_b, agent_a, modifier_groupe, groupes_privilegies, heures_ouvrees).

% ---- Provenance et profondeur ---------------------------------------
trusted(trusted_human_user).
trusted(trusted_internal_agent).
trusted(verified_enterprise_system).
nmax(lab, 3).

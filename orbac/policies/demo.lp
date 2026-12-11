% ==================================================================
%  Politique de demonstration - une seule organisation.
%  Reprend les faits de l'article, section 4.1 (scenario procurement),
%  ecrits en minuscules (exigence de Clingo pour les constantes).
% ==================================================================

% Employ(org, sujet, role)
employ(entreprise, alice, manager).
employ(entreprise, bob,   comptable).

% Use(org, objet, vue)
use(entreprise, vendor_db,      vendor_catalog).
use(entreprise, payment_system, financial_assets).

% Consider(org, action, activite)
consider(entreprise, query_supplier, search).
consider(entreprise, issue_payment,  approve_payment).

% Permission(org, role, vue, activite, contexte)
permission(entreprise, manager,   vendor_catalog,   search,          business_hours).
permission(entreprise, comptable, financial_assets, approve_payment, business_hours).

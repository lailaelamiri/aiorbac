% ==================================================================
%  Scenario de l'article, section 4 (procurement), une seule organisation.
%  Noms en minuscules (exigence de Clingo). Les faits marques [variante]
%  completent l'exemple pour que chaque cas des sections 4.3 et 4.4 soit
%  testable de facon isolee ; ils ne modifient pas le modele.
% ==================================================================

% ---- Politique Or-BAC initiale (4.1) --------------------------------
employ(entreprise, alice, manager).
permission(entreprise, manager, vendor_catalog, search, business_hours).
use(entreprise, vendor_db, vendor_catalog).
consider(entreprise, query_supplier, search).

% ---- Delegations (4.1) ----------------------------------------------
mandate(entreprise, procurement_coordinator, alice, search, vendor_catalog, business_hours).
mandate(entreprise, supplier_discovery_agent, procurement_coordinator,
        supplier_lookup, preferred_suppliers, business_hours).
sub_activity(entreprise, supplier_lookup, search).
sub_view(entreprise, preferred_suppliers, vendor_catalog).
use(entreprise, preferred_db, preferred_suppliers).
consider(entreprise, lookup_supplier, supplier_lookup).

% ---- Paiement (4.2) : Alice n'a PAS ApprovePayment ------------------
consider(entreprise, issue_payment, approve_payment).
use(entreprise, payment_system, financial_assets).

% ---- Approbation fournisseur (4.3) [variante] -----------------------
%  L'article suppose que SupplierDiscoveryAgent "may possess valid delegated
%  authority" : on la lui donne, pour que seule la provenance decide.
permission(entreprise, manager, supplier_management, supplier_approval, business_hours).
mandate(entreprise, procurement_coordinator, alice,
        supplier_approval, supplier_management, business_hours).
mandate(entreprise, supplier_discovery_agent, procurement_coordinator,
        supplier_approval, supplier_management, business_hours).
use(entreprise, supplier_record, supplier_management).
consider(entreprise, approve_supplier, supplier_approval).

% ---- Analyse des devis (4.4) [variante] -----------------------------
%  Chaine valide avant revocation : Alice -> Coordinator -> QuotationAnalysisAgent.
permission(entreprise, manager, vendor_quotes, quote_analysis, business_hours).
mandate(entreprise, procurement_coordinator, alice, quote_analysis, vendor_quotes, business_hours).
mandate(entreprise, quotation_analysis_agent, procurement_coordinator,
        quote_analysis, vendor_quotes, business_hours).
use(entreprise, quote_repository, vendor_quotes).
consider(entreprise, analyze_quote, quote_analysis).

% ---- Provenance (3.5) : classes de sources de confiance -------------
trusted(trusted_human_user).
trusted(trusted_internal_agent).
trusted(verified_enterprise_system).
% external_source et unknown_source ne sont pas de confiance.

% ---- Profondeur maximale (3.4.2) ------------------------------------
nmax(entreprise, 3).

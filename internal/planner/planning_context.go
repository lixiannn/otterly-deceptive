package planner

import (
	"sort"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
)

type PlanningContext struct {
	AllowedSecuritySchemes    []string `json:"allowed_security_schemes,omitempty"`
	DiscoveryPath             string   `json:"discovery_path,omitempty"`
	DecoyCoveragePercent      int      `json:"decoy_coverage_percent"`
	RequiredDecoyCount        int      `json:"required_decoy_count"`
	AnchorStrategy            string   `json:"anchor_strategy,omitempty"`
	AnchorIncludeOperationIDs []string `json:"anchor_include_operation_ids,omitempty"`
	AnchorExcludeOperationIDs []string `json:"anchor_exclude_operation_ids,omitempty"`
	EligibleAnchorIDs         []string `json:"eligible_anchor_ids,omitempty"`
	AllowedDataDomains        []string `json:"allowed_data_domains,omitempty"`
	AllowedHosts              []string `json:"allowed_hosts,omitempty"`
	Locale                    string   `json:"locale,omitempty"`
	Timezone                  string   `json:"timezone,omitempty"`
	Currency                  string   `json:"currency,omitempty"`
}

func ContextForService(cfg config.Service, specs ...model.Spec) PlanningContext {
	context := PlanningContext{
		DecoyCoveragePercent:      cfg.DecoyCoverage(),
		AnchorStrategy:            cfg.Planning.AnchorStrategy,
		AnchorIncludeOperationIDs: append([]string(nil), cfg.Planning.AnchorIncludeOperationIDs...),
		AnchorExcludeOperationIDs: append([]string(nil), cfg.Planning.AnchorExcludeOperationIDs...),
		AllowedDataDomains:        append([]string(nil), cfg.Planning.AllowedDataDomains...),
		AllowedHosts:              append([]string(nil), cfg.Planning.AllowedHosts...),
		Locale:                    cfg.Planning.Locale, Timezone: cfg.Planning.Timezone, Currency: cfg.Planning.Currency,
	}
	if context.AnchorStrategy == "" {
		context.AnchorStrategy = "all"
	}
	if len(specs) > 0 {
		eligible := selectReferenceOperations(specs[0], context)
		context.EligibleAnchorIDs = make([]string, 0, len(eligible))
		for _, operation := range eligible {
			context.EligibleAnchorIDs = append(context.EligibleAnchorIDs, operation.ID)
		}
		context.RequiredDecoyCount = requiredDecoyCount(len(specs[0].Operations), context.DecoyCoveragePercent)
	}
	if cfg.SyntheticAuth.Enabled {
		for name := range cfg.SyntheticAuth.Schemes {
			context.AllowedSecuritySchemes = append(context.AllowedSecuritySchemes, name)
		}
		sort.Strings(context.AllowedSecuritySchemes)
	}
	if cfg.Discovery.Enabled {
		context.DiscoveryPath = cfg.Discovery.Path
	}
	return context
}

func requiredDecoyCount(operations, percent int) int {
	if operations <= 0 || percent <= 0 {
		return 0
	}
	return (operations*percent + 99) / 100
}

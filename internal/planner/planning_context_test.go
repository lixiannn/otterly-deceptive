package planner

import (
	"reflect"
	"testing"

	"github.com/lixiannn/otterly-deceptive/internal/config"
)

func TestContextForServiceUsesConfiguredPlanningConstraints(t *testing.T) {
	cfg := config.Service{
		SyntheticAuth: config.SyntheticAuth{
			Enabled: true,
			Schemes: map[string]config.SyntheticAuthScheme{
				"zeta":  {Type: "bearer"},
				"alpha": {Type: "api_key"},
			},
		},
		Discovery: config.Discovery{Enabled: true, Path: "/.well-known/api"},
	}
	context := ContextForService(cfg)
	if !reflect.DeepEqual(context.AllowedSecuritySchemes, []string{"alpha", "zeta"}) || context.DiscoveryPath != "/.well-known/api" {
		t.Fatalf("ContextForService() = %+v", context)
	}

	cfg.SyntheticAuth.Enabled = false
	context = ContextForService(cfg)
	if len(context.AllowedSecuritySchemes) != 0 {
		t.Fatalf("disabled synthetic auth leaked schemes: %+v", context)
	}
}

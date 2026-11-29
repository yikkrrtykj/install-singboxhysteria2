package monitoring

// OpenAPI / DTO consistency tests for the UM-D monitoring read API. They keep
// the published spec, the route inventory and the Go DTOs from drifting.

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// RouteDescriptor is one documented monitoring read endpoint.
type RouteDescriptor struct {
	Method string
	Path   string
}

// RouteInventory is the closed set of UM-D monitoring read endpoints. It must
// match both the Web handler dispatch and the published OpenAPI document.
func RouteInventory() []RouteDescriptor {
	return []RouteDescriptor{
		{Method: "GET", Path: "/web/api/monitoring/overview"},
		{Method: "GET", Path: "/web/api/monitoring/nodes"},
		{Method: "GET", Path: "/web/api/monitoring/nodes/{node_id}"},
		{Method: "GET", Path: "/web/api/monitoring/nodes/{node_id}/metrics"},
		{Method: "GET", Path: "/web/api/monitoring/windows"},
		{Method: "GET", Path: "/web/api/monitoring/topology"},
		{Method: "GET", Path: "/web/api/monitoring/timeline"},
	}
}

func loadUMSpec(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/um-c-auth-api.openapi.json")
	if err != nil {
		t.Fatalf("read UM-C OpenAPI: %v", err)
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse UM-C OpenAPI: %v", err)
	}
	return spec
}

func TestMonitoringOpenAPIMatchesRouteInventory(t *testing.T) {
	spec := loadUMSpec(t)
	paths, _ := spec["paths"].(map[string]any)
	if paths == nil {
		t.Fatal("OpenAPI paths missing")
	}
	documented := 0
	for path, methods := range paths {
		if !strings.HasPrefix(path, "/web/api/monitoring/") {
			continue
		}
		methodsMap, _ := methods.(map[string]any)
		if _, ok := methodsMap["get"]; !ok {
			t.Fatalf("monitoring path %s has no GET operation", path)
		}
		documented++
	}
	if documented != len(RouteInventory()) {
		t.Fatalf("documented monitoring paths=%d inventory=%d", documented, len(RouteInventory()))
	}
	for _, route := range RouteInventory() {
		if _, ok := paths[route.Path]; !ok {
			t.Fatalf("route %s %s missing from OpenAPI", route.Method, route.Path)
		}
	}
	// Every operation needs the bounded/authorization response envelope.
	for _, route := range RouteInventory() {
		op := paths[route.Path].(map[string]any)["get"].(map[string]any)
		responses, _ := op["responses"].(map[string]any)
		for _, status := range []string{"200", "400", "401", "403", "404", "405", "503"} {
			if _, ok := responses[status]; !ok {
				t.Fatalf("%s responses missing %s", route.Path, status)
			}
		}
	}
}

func TestMonitoringOpenAPIReferencesResolve(t *testing.T) {
	spec := loadUMSpec(t)
	components, _ := spec["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	responses, _ := components["responses"].(map[string]any)
	if schemas == nil || responses == nil {
		t.Fatal("components missing")
	}
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			if ref, ok := typed["$ref"].(string); ok {
				parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
				if len(parts) != 3 || parts[0] != "components" {
					t.Fatalf("unexpected $ref shape %q", ref)
				}
				var bucket map[string]any
				switch parts[1] {
				case "schemas":
					bucket = schemas
				case "responses":
					bucket = responses
				default:
					return
				}
				if _, ok := bucket[parts[2]]; !ok {
					t.Fatalf("unresolved $ref %q", ref)
				}
			}
			for _, child := range typed {
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(spec)
}

// dtoSchema pairs one Go DTO with the OpenAPI schema that must describe it.
var dtoSchema = map[string]any{
	"MonitoringOverview":           Overview{},
	"MonitoringEventRef":           EventRef{},
	"MonitoringWindow":             TimeWindow{},
	"MonitoringSourceAvailability": SourceAvailability{},
	"MonitoringNodeList":           NodeList{},
	"MonitoringNodeRow":            NodeRow{},
	"MonitoringNodeDetail":         NodeDetail{},
	"MonitoringMetricsHistory":     MetricsHistory{},
	"MonitoringMetricPoint":        MetricPoint{},
	"MonitoringWindowsWall":        WindowsWall{},
	"MonitoringWindowsNode":        WindowsNode{},
	"MonitoringTopology":           Topology{},
	"MonitoringTimeline":           Timeline{},
	"MonitoringTimelineItem":       TimelineItem{},
}

func jsonFieldSet(value any) map[string]bool {
	out := map[string]bool{}
	typ := reflect.TypeOf(value)
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := field.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			continue
		}
		out[name] = true
	}
	return out
}

func TestMonitoringOpenAPIModelsMatchDTOs(t *testing.T) {
	spec := loadUMSpec(t)
	components, _ := spec["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	mismatch := false
	names := make([]string, 0, len(dtoSchema))
	for name := range dtoSchema {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		schema, _ := schemas[name].(map[string]any)
		if schema == nil {
			t.Errorf("schema %s missing", name)
			mismatch = true
			continue
		}
		props, _ := schema["properties"].(map[string]any)
		documented := map[string]bool{}
		for key := range props {
			documented[key] = true
		}
		actual := jsonFieldSet(dtoSchema[name])
		for key := range actual {
			if !documented[key] {
				t.Errorf("schema %s missing Go DTO field %q", name, key)
				mismatch = true
			}
		}
		for key := range documented {
			if !actual[key] {
				t.Errorf("schema %s documents unknown field %q", name, key)
				mismatch = true
			}
		}
	}
	if mismatch {
		t.Fatal("OpenAPI monitoring models drift from the Go DTOs")
	}
}

func TestMonitoringRouteInventoryUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, route := range RouteInventory() {
		key := route.Method + " " + route.Path
		if seen[key] {
			t.Fatalf("duplicate monitoring route %s", key)
		}
		seen[key] = true
	}
	// Every monitoring route must be GET-only: the whole surface is read-only.
	for _, route := range RouteInventory() {
		if route.Method != "GET" {
			t.Fatalf("non-read monitoring route %s %s", route.Method, route.Path)
		}
	}
}

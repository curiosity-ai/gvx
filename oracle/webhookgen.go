package main

// genWebhookTypesCS writes the Go type model of the Kubernetes API types that
// webhook/pkg/injector decodes and encodes with encoding/json: the
// AdmissionReview of admission/v1beta1, core/v1 Pod, the
// MutatingWebhookConfiguration of admissionregistration/v1beta1, and
// meta/v1 Status. The model lists, for every reachable type, its kind and,
// for structs, the JSON fields in encoding order (embedded structs flattened
// as encoding/json does). Types with their own JSON methods become named
// special kinds that the C# side implements by hand. The C# engine
// (src/Gvx.Runsc/Webhook/GoJsonModel.cs) decodes and encodes through it.

import (
	"bufio"
	"encoding"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"

	admv1beta1 "k8s.io/api/admission/v1beta1"
	admregv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// webhookSpecial maps types with JSON methods to their C# kind.
var webhookSpecial = map[reflect.Type]string{
	reflect.TypeOf(resource.Quantity{}):    "Quantity",
	reflect.TypeOf(metav1.Time{}):          "Time",
	reflect.TypeOf(intstr.IntOrString{}):   "IntOrString",
	reflect.TypeOf(runtime.RawExtension{}): "RawExtension",
	reflect.TypeOf(metav1.FieldsV1{}):      "FieldsV1",
}

type webhookTypeGen struct {
	ids   map[reflect.Type]int
	order []reflect.Type
}

func (g *webhookTypeGen) id(t reflect.Type) int {
	if i, ok := g.ids[t]; ok {
		return i
	}
	i := len(g.order)
	g.ids[t] = i
	g.order = append(g.order, t)
	return i
}

var (
	jsonMarshalerType   = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textMarshalerType   = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

func hasJSONMethods(t reflect.Type) bool {
	p := reflect.PointerTo(t)
	for _, i := range []reflect.Type{jsonMarshalerType, jsonUnmarshalerType, textMarshalerType, textUnmarshalerType} {
		if t.Implements(i) || p.Implements(i) {
			return true
		}
	}
	return false
}

type webhookField struct {
	name      string
	omitEmpty bool
	goName    string
	typ       reflect.Type
}

// fields flattens t's JSON fields in encoding order. Embedded structs
// without a JSON name are promoted in place; duplicate names fail.
func webhookFields(t reflect.Type) ([]webhookField, error) {
	var out []webhookField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if !f.IsExported() && !f.Anonymous {
			continue
		}
		for _, o := range strings.Split(opts, ",") {
			switch o {
			case "", "omitempty", "inline":
			default:
				return nil, fmt.Errorf("%v.%s: json option %q", t, f.Name, o)
			}
		}
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() != reflect.Struct || hasJSONMethods(ft) {
				return nil, fmt.Errorf("%v.%s: unsupported embedding", t, f.Name)
			}
			sub, err := webhookFields(ft)
			if err != nil {
				return nil, err
			}
			for _, s := range sub {
				s.goName = f.Name + "." + s.goName
				out = append(out, s)
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, webhookField{name: name, omitEmpty: strings.Contains(","+opts+",", ",omitempty,"), goName: f.Name, typ: f.Type})
	}
	seen := map[string]bool{}
	for _, f := range out {
		if seen[f.name] {
			return nil, fmt.Errorf("%v: duplicate JSON name %q", t, f.name)
		}
		seen[f.name] = true
	}
	return out, nil
}

func genWebhookTypesCS(path string) error {
	g := &webhookTypeGen{ids: map[reflect.Type]int{}}
	roots := []struct {
		name string
		t    reflect.Type
	}{
		{"AdmissionReview", reflect.TypeOf(admv1beta1.AdmissionReview{})},
		{"Pod", reflect.TypeOf(corev1.Pod{})},
		{"MutatingWebhookConfiguration", reflect.TypeOf(admregv1beta1.MutatingWebhookConfiguration{})},
		{"Status", reflect.TypeOf(metav1.Status{})},
	}
	for _, r := range roots {
		g.id(r.t)
	}
	// Discover every reachable type first, so ids follow discovery order.
	for i := 0; i < len(g.order); i++ {
		t := g.order[i]
		if _, ok := webhookSpecial[t]; ok {
			continue
		}
		switch t.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Slice:
			if t.Kind() != reflect.Slice || t.Elem().Kind() != reflect.Uint8 {
				g.id(t.Elem())
			}
		case reflect.Struct:
			fs, err := webhookFields(t)
			if err != nil {
				return err
			}
			for _, f := range fs {
				g.id(f.typ)
			}
		}
	}
	var body strings.Builder
	for i := 0; i < len(g.order); i++ {
		t := g.order[i]
		var kind string
		var extra string
		if s, ok := webhookSpecial[t]; ok {
			kind = s
		} else {
			if t.Kind() != reflect.Pointer && hasJSONMethods(t) {
				return fmt.Errorf("type %v has JSON methods but no special kind", t)
			}
			switch t.Kind() {
			case reflect.Bool:
				kind = "Bool"
			case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Int:
				kind = "Int"
				extra = fmt.Sprintf(", bits: %d", t.Bits())
			case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint:
				kind = "Uint"
				extra = fmt.Sprintf(", bits: %d", t.Bits())
			case reflect.String:
				kind = "String"
			case reflect.Struct:
				kind = "Struct"
			case reflect.Pointer:
				kind = "Ptr"
			case reflect.Slice:
				if t.Elem().Kind() == reflect.Uint8 && !hasJSONMethods(t.Elem()) {
					kind = "Bytes"
				} else {
					kind = "Slice"
				}
			case reflect.Map:
				if t.Key().Kind() != reflect.String || hasJSONMethods(t.Key()) {
					return fmt.Errorf("map %v: unsupported key", t)
				}
				kind = "Map"
			default:
				return fmt.Errorf("type %v: unsupported kind %v", t, t.Kind())
			}
		}
		fmt.Fprintf(&body, "        t[%d] = new(GoKind.%s, %q%s);\n", i, kind, t.String(), extra)
	}
	// Links, after every type exists.
	var links strings.Builder
	for i := 0; i < len(g.order); i++ {
		t := g.order[i]
		if _, ok := webhookSpecial[t]; ok {
			continue
		}
		switch t.Kind() {
		case reflect.Pointer, reflect.Map:
			fmt.Fprintf(&links, "        t[%d].Elem = t[%d];\n", i, g.id(t.Elem()))
		case reflect.Slice:
			if t.Elem().Kind() != reflect.Uint8 {
				fmt.Fprintf(&links, "        t[%d].Elem = t[%d];\n", i, g.id(t.Elem()))
			}
		case reflect.Struct:
			fs, err := webhookFields(t)
			if err != nil {
				return err
			}
			fmt.Fprintf(&links, "        t[%d].Fields =\n        [\n", i)
			for _, f := range fs {
				fmt.Fprintf(&links, "            new(%q, %q, t[%d], %v),\n", f.name, f.goName, g.id(f.typ), f.omitEmpty)
			}
			fmt.Fprintf(&links, "        ];\n")
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "// Code generated by oracle webhook-types-cs from the k8s.io API types. DO NOT EDIT.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "namespace Gvx.Webhook;")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "internal static partial class K8sTypes")
	fmt.Fprintln(w, "{")
	for i, r := range roots {
		fmt.Fprintf(w, "    /// <summary>The model of %v.</summary>\n", r.t)
		fmt.Fprintf(w, "    public static GoType %s => All[%d];\n\n", r.name, i)
	}
	fmt.Fprintf(w, "    private static GoType[] Build()\n    {\n        var t = new GoType[%d];\n", len(g.order))
	w.WriteString(body.String())
	w.WriteString(links.String())
	fmt.Fprintln(w, "        return t;")
	fmt.Fprintln(w, "    }")
	fmt.Fprintln(w, "}")
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

package repository

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// Every field a save may send is stored. Seven were read, shown and sent back,
// and left out of the statement: the page said "Saved." and the old values came
// back.
func TestGlobalSettingsStoreEveryField(t *testing.T) {
	db := openBackupTestDB(t)
	repo := NewGlobalSettingsRepository(db)
	ctx := context.Background()
	before, err := repo.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stored := func(s *model.GlobalSettings) map[string]reflect.Value {
		out := map[string]reflect.Value{}
		for i := range reflect.TypeOf(*s).NumField() {
			tag, _, _ := strings.Cut(reflect.TypeOf(*s).Field(i).Tag.Get("json"), ",")
			v := reflect.ValueOf(*s).Field(i)
			if v.Kind() == reflect.Pointer {
				if v.IsNil() {
					v = reflect.New(v.Type().Elem())
				}
				v = v.Elem()
			}
			out[tag] = v
		}
		return out
	}
	old := stored(before)

	var req model.UpdateGlobalSettingsRequest
	want := map[string]any{}
	fields := reflect.ValueOf(&req).Elem()
	for i := range fields.NumField() {
		tag, _, _ := strings.Cut(fields.Type().Field(i).Tag.Get("json"), ",")
		was, ok := old[tag]
		if !ok {
			t.Errorf("%s can be sent and is not read back", tag)
			continue
		}
		var next reflect.Value
		switch was.Kind() {
		case reflect.Bool:
			next = reflect.ValueOf(!was.Bool())
		case reflect.Int:
			next = reflect.ValueOf(int(was.Int()) + 1)
		case reflect.String:
			next = reflect.ValueOf("x" + strings.TrimPrefix(was.String(), "x"))
		default:
			t.Fatalf("%s is a %s: teach this test about it", tag, was.Kind())
		}
		if fields.Field(i).Kind() == reflect.Pointer {
			p := reflect.New(was.Type())
			p.Elem().Set(next.Convert(was.Type()))
			next = p
		}
		fields.Field(i).Set(next.Convert(fields.Type().Field(i).Type))
		if next.Kind() == reflect.Pointer {
			next = next.Elem()
		}
		want[tag] = next.Interface()
	}
	if _, err := repo.Update(ctx, &req); err != nil {
		t.Fatal(err)
	}
	after, err := repo.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for tag, got := range stored(after) {
		if w, ok := want[tag]; ok && got.Interface() != w {
			t.Errorf("%s: sent %v, stored %v", tag, w, got.Interface())
		}
	}
}

package server

import (
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestTaskCollectionPage(t *testing.T) {
	for _, test := range []struct {
		url                string
		wantPage, wantSize int
		wantOffset         int
		wantErr            bool
	}{
		{"/", 0, defaultTaskCollectionPageSize, 0, false},
		{"/?page=2&size=50", 2, 50, 100, false},
		{"/?page=-1", 0, 0, 0, true},
		{"/?size=101", 0, 0, 0, true},
	} {
		req := httptest.NewRequest("GET", test.url, nil)
		page, size, offset, err := taskCollectionPage(req)
		if (err != nil) != test.wantErr || !test.wantErr && (page != test.wantPage || size != test.wantSize || offset != test.wantOffset) {
			t.Fatalf("%s: page,size,offset,err=(%d,%d,%d,%v)", test.url, page, size, offset, err)
		}
	}
}

func TestTaskCollectionAssetIDs(t *testing.T) {
	req := httptest.NewRequest("GET", "/?asset_ids=3,1,3", nil)
	ids, err := taskCollectionAssetIDs(req)
	if err != nil || !reflect.DeepEqual(ids, []int64{3, 1}) {
		t.Fatalf("ids=%v err=%v", ids, err)
	}
	if _, err := taskCollectionAssetIDs(httptest.NewRequest("GET", "/?asset_ids=0", nil)); err == nil {
		t.Fatal("invalid asset id was accepted")
	}
}

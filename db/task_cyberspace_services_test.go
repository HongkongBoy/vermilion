package db

import "testing"

func TestTaskCyberspaceApprovedServicesCanonicalizesAndFailsClosed(t *testing.T) {
	intent := &Node{Payload: []byte(`{
"source":"cyberspace_search","execution_mode":"approved_services","scope_host":"example.test",
"service_hints":[
 {"host":"portal.example.test","protocol":"https","port":"443","connect_address":"198.51.100.18","http_host":"vhost.example.test","tls_mode":"explicit","tls_server_name":"vhost.example.test"},
 {"host":"portal.example.test","protocol":"https","port":"443","connect_address":"198.51.100.18"}
]}`)}
	profiles, restricted := TaskCyberspaceApprovedServices(intent)
	if !restricted || len(profiles) != 1 {
		t.Fatalf("restricted=%t profiles=%+v", restricted, profiles)
	}
	profile := profiles[0]
	if profile.Host != "portal.example.test" || profile.ConnectAddress != "198.51.100.18" || profile.HTTPHost != "vhost.example.test" || profile.TLSServerName != "vhost.example.test" {
		t.Fatalf("profile = %+v", profile)
	}

	malformed := &Node{Payload: []byte(`{"source":"cyberspace_search","execution_mode":"approved_services","service_hints":[{"host":"example.test","port":"bad"}]}`)}
	profiles, restricted = TaskCyberspaceApprovedServices(malformed)
	if !restricted || len(profiles) != 0 {
		t.Fatalf("malformed restricted=%t profiles=%+v", restricted, profiles)
	}
}

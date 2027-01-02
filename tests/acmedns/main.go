// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

// acmedns is a DNS server for the ACME DNS-01 integration tests
// (test_dns_challenge.yaml). It is authoritative for one test zone and
// serves the TXT records set through its HTTP API, which the test DNS
// challenge script (tests/certs/dns_hook.sh) calls:
//
//	POST /present?fqdn=<name>&value=<value>   add a TXT value
//	POST /cleanup?fqdn=<name>&value=<value>   remove that TXT value
//	GET  /history                             the changes, one on each line
//	GET  /txt?fqdn=<name>                     the current values
//
// The Pebble challenge test server is not used: it does not answer SOA
// queries, which certmagic needs to find the zone of a record.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

type server struct {
	zone string // with the trailing dot

	mu      sync.Mutex
	txt     map[string][]string
	history []string
}

func fqdnKey(name string) string {
	return dns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
}

func (s *server) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	for _, q := range r.Question {
		name := strings.ToLower(q.Name)
		header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 1}
		switch q.Qtype {
		case dns.TypeSOA:
			// Only the zone has a SOA: the client walks up to it
			if name == s.zone {
				m.Answer = append(m.Answer, &dns.SOA{Hdr: header, Ns: "ns." + s.zone, Mbox: "admin." + s.zone,
					Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 1})
			}
		case dns.TypeNS:
			if name == s.zone {
				m.Answer = append(m.Answer, &dns.NS{Hdr: header, Ns: "ns." + s.zone})
			}
		case dns.TypeTXT:
			s.mu.Lock()
			for _, value := range s.txt[name] {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: header, Txt: []string{value}})
			}
			s.mu.Unlock()
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)})
		}
	}
	_ = w.WriteMsg(m)
}

func (s *server) change(action string, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	fqdn, value := fqdnKey(r.URL.Query().Get("fqdn")), r.URL.Query().Get("value")
	if fqdn == "." || value == "" {
		http.Error(w, "fqdn and value are required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values := s.txt[fqdn]
	if action == "present" {
		// Additive: the value is added to the record set, once
		if !slices.Contains(values, value) {
			s.txt[fqdn] = append(values, value)
		}
	} else {
		// Only the given value is removed
		s.txt[fqdn] = slices.DeleteFunc(values, func(v string) bool { return v == value })
	}
	s.history = append(s.history, fmt.Sprintf("%s %s %s", action, fqdn, value))
	fmt.Fprintln(w, "ok") //nolint:errcheck
}

func main() {
	dnsAddr := flag.String("dns", "127.0.0.1:8053", "DNS listen address (UDP and TCP)")
	httpAddr := flag.String("http", "127.0.0.1:8055", "HTTP API listen address")
	zone := flag.String("zone", "example.test", "zone the server is authoritative for")
	flag.Parse()

	s := &server{zone: fqdnKey(*zone), txt: map[string][]string{}}
	for _, network := range []string{"udp", "tcp"} {
		dnsServer := &dns.Server{Addr: *dnsAddr, Net: network, Handler: dns.HandlerFunc(s.serveDNS)}
		go func() {
			log.Fatalf("dns %s server: %v", dnsServer.Net, dnsServer.ListenAndServe())
		}()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/present", func(w http.ResponseWriter, r *http.Request) { s.change("present", w, r) })
	mux.HandleFunc("/cleanup", func(w http.ResponseWriter, r *http.Request) { s.change("cleanup", w, r) })
	mux.HandleFunc("/history", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, line := range s.history {
			fmt.Fprintln(w, line) //nolint:errcheck
		}
	})
	mux.HandleFunc("/txt", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, value := range s.txt[fqdnKey(r.URL.Query().Get("fqdn"))] {
			fmt.Fprintln(w, value) //nolint:errcheck
		}
	})
	log.Printf("acmedns: zone %s dns %s http %s", s.zone, *dnsAddr, *httpAddr)
	log.Fatal(http.ListenAndServe(*httpAddr, mux))
}

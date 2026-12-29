// SPDX-License-Identifier: MIT
package controller

import (
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/policy"
)

func onDemandFixture(t *testing.T) (*OnDemand, OnDemandContext) {
	t.Helper()
	o := &OnDemand{}
	rules := policy.Compile(policy.OnDemandPolicy{Kind: policy.MacInterfaces, Interfaces: policy.WiFiSet, SSIDMode: policy.OnlySSIDs, SSIDs: []string{"test"}}, policy.MacOS).Rules
	if len(rules) == 0 {
		t.Fatal("empty fixture")
	}
	if err := o.Selection(1, &OnDemandSelection{ProfileID: "p", Owner: "u", Rules: rules}, 0, false); err != nil {
		t.Fatal(err)
	}
	return o, OnDemandContext{Generation: 1, Accepting: true, ConsoleKnown: true, ConsoleOwner: "u"}
}
func TestOnDemandReportsAndFences(t *testing.T) {
	o, c := onDemandFixture(t)
	if err := o.Link(policy.WiFiNetwork, "wlan0", time.Second); err != nil {
		t.Fatal(err)
	}
	if d := o.Decide(c); d.Reason != "pending" {
		t.Fatal(d)
	}
	if ask, err := o.Reporters(o.epoch, time.Second, 1, true); err != nil || !ask {
		t.Fatal(ask, err)
	}
	value := "test"
	if ok, _ := o.Report("wlan0", 0, &value, true, true); ok {
		t.Fatal("stale accepted")
	}
	if ok, _ := o.Report("wlan0", time.Second, &value, false, true); ok {
		t.Fatal("ineligible accepted")
	}
	if ok, err := o.Report("wlan0", time.Second, &value, true, true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	d := o.Decide(c)
	if d.Decision != policy.DecisionConnect || d.Ticket == nil || !o.Current(d.Ticket, c) {
		t.Fatal(d)
	}
	if err := o.BeginInput(); err != nil {
		t.Fatal(err)
	}
	if o.Current(d.Ticket, c) {
		t.Fatal("old ticket admitted")
	}
	_ = o.EndInput()
	d = o.Decide(c)
	c.Generation++
	if o.Current(d.Ticket, c) {
		t.Fatal("old generation admitted")
	}
	c.Generation--
	d = o.Decide(c)
	c.Operation++
	if o.Current(d.Ticket, c) {
		t.Fatal("old operation admitted")
	}
	if ok, _ := o.Report("wlan0", time.Second, &value, true, true); ok {
		t.Fatal("duplicate accepted")
	}
}
func TestOnDemandPolicyAndTimeout(t *testing.T) {
	o, c := onDemandFixture(t)
	_ = o.Link(policy.WiFiNetwork, "wlan0", 0)
	_, _ = o.Reporters(o.epoch, 0, 1, true)
	if o.Settle(o.epoch, 3*time.Second-time.Nanosecond) || !o.Settle(o.epoch, 3*time.Second) {
		t.Fatal("settle deadline")
	}
	if d := o.Decide(c); d.Decision != policy.HoldSSIDUnavailable || d.Ticket != nil {
		t.Fatal(d)
	}
	_ = o.Link(policy.Ethernet, "eth0", 4*time.Second)
	c.Intended = "p"
	d := o.Decide(c)
	if d.Decision != policy.DecisionDisconnect || d.Ticket == nil {
		t.Fatal(d)
	}
	c.Intended = "other"
	if o.Current(d.Ticket, c) {
		t.Fatal("stopped another profile")
	}
	c.Intended = ""
	c.ConsoleOwner = "other"
	if d := o.Decide(c); d.Reason != "ownerNotConsoleUser" {
		t.Fatal(d)
	}
	c.ConsoleOwner = "u"
	c.Recovery = true
	if d := o.Decide(c); d.Reason != "recovering" {
		t.Fatal(d)
	}
	if err := o.Selection(2, nil, 5*time.Second, false); err != nil {
		t.Fatal(err)
	}
	if err := o.Selection(1, &OnDemandSelection{ProfileID: "p", Owner: "u", Rules: []policy.Rule{{Interface: policy.Any, Action: policy.Connect}}}, 6*time.Second, false); err != nil {
		t.Fatal(err)
	}
	if d := o.Decide(c); d.Reason != "disarmed" {
		t.Fatal(d)
	}
}
func TestOnDemandWakeAndStartup(t *testing.T) {
	o, c := onDemandFixture(t)
	_ = o.Link(policy.WiFiNetwork, "wlan0", 0)
	_ = o.Selection(2, o.armed, 0, true)
	if ask, err := o.Reporters(o.epoch, 0, 0, true); err != nil || ask {
		t.Fatal(ask, err)
	}
	if o.Settle(o.epoch, 3*time.Second) || !o.Settle(o.epoch, 10*time.Second) {
		t.Fatal("startup settle")
	}
	wall := time.Unix(1000, 0)
	recent := wall.Add(-time.Second)
	o.Sleep(10 * time.Second)
	w, err := o.Wake(15*time.Second, wall, &recent)
	if err != nil || !w.BumpSockets || w.ForceHandshake {
		t.Fatal(w, err)
	}
	if d := o.Decide(c); d.Reason != "pending" {
		t.Fatal(d)
	}
	w, err = o.Wake(20*time.Second, wall, nil)
	if err != nil || !w.ForceHandshake || !o.AwaitingHandshake() {
		t.Fatal(w, err)
	}
	o.HandshakeCompleted()
	if o.AwaitingHandshake() {
		t.Fatal("handshake not cleared")
	}
}

func TestOnDemandAsyncCallbacks(t *testing.T) {
	o, _ := onDemandFixture(t)
	_ = o.Link(policy.WiFiNetwork, "wlan0", time.Second)
	old, _ := o.AskEpoch()
	_ = o.Link(policy.WiFiNetwork, "wlan1", 2*time.Second)
	if asked, _ := o.Reporters(old, 2*time.Second, 1, true); asked {
		t.Fatal("stale reporter count")
	}
	current, _ := o.AskEpoch()
	if asked, _ := o.Reporters(current, 2*time.Second, 1, true); !asked {
		t.Fatal("fresh reporter count ignored")
	}
	token, ok := o.SettleToken()
	if !ok {
		t.Fatal("missing settle token")
	}
	_ = o.BeginInput()
	_ = o.EndInput()
	if !o.Settle(token, 5*time.Second) {
		t.Fatal("unrelated input lost timer")
	}
	_ = o.Link(policy.WiFiNetwork, "wlan2", 6*time.Second)
	current, _ = o.AskEpoch()
	_, _ = o.Reporters(current, 6*time.Second, 1, true)
	if o.Settle(token, 20*time.Second) {
		t.Fatal("old timer ended new settle")
	}
}

func TestOnDemandHoldsUntilTheFirstLink(t *testing.T) {
	wifi, c := onDemandFixture(t)
	c.Intended = "p"
	always := &OnDemand{}
	if err := always.Selection(1, &OnDemandSelection{ProfileID: "p", Owner: "u", Rules: []policy.Rule{{Interface: policy.Any, Action: policy.Connect}}}, 0, false); err != nil {
		t.Fatal(err)
	}
	idle := c
	idle.Intended = ""
	for _, tc := range []struct {
		o *OnDemand
		c OnDemandContext
	}{{wifi, c}, {always, idle}} {
		if d := tc.o.Decide(tc.c); d.Ticket != nil || d.Reason != "pending" {
			t.Fatal("decided without evidence", d)
		}
		_ = tc.o.Link(policy.NoNetwork, "", time.Second)
		if d := tc.o.Decide(tc.c); d.Ticket != nil {
			t.Fatal("decided without a network", d)
		}
		_ = tc.o.Link(policy.Ethernet, "eth0", 2*time.Second)
		if d := tc.o.Decide(tc.c); d.Ticket == nil || !tc.o.Current(d.Ticket, tc.c) {
			t.Fatal("no decision on Ethernet", d)
		}
	}
	_ = wifi.Link(policy.WiFiNetwork, "wlan0", 3*time.Second)
	_, _ = wifi.Reporters(wifi.epoch, 3*time.Second, 1, true)
	name := "test"
	_, _ = wifi.Report("wlan0", 3*time.Second, &name, true, true)
	c.Intended = ""
	if d := wifi.Decide(c); d.Decision != policy.DecisionConnect || d.Ticket == nil {
		t.Fatal("matching Wi-Fi", d)
	}
}

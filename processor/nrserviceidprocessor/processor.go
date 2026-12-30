// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nrserviceidprocessor // import "github.com/newrelic-forks/opentelemetry-collector-contrib/processor/nrserviceidprocessor"

import (
	"context"
	"fmt"
	"math"
	"path"
	"strings"
	"time"

	"github.com/newrelic-forks/opentelemetry-collector-contrib/pkg/nrserviceid"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

const (
	obiDistro    = "opentelemetry-ebpf-instrumentation"
	ebpfProfiler = "ebpf-profiler"
)

type nrServiceID struct {
	extension                component.ID
	resolver                 nrserviceid.Resolver
	dropUnidentifiedProfiles bool
}

// start resolves the extension here because a factory receives no host.
func (p *nrServiceID) start(_ context.Context, host component.Host) error {
	ext, ok := host.GetExtensions()[p.extension]
	if !ok {
		return fmt.Errorf("extension %q not found", p.extension)
	}
	resolver, ok := ext.(nrserviceid.Resolver)
	if !ok {
		return fmt.Errorf("extension %q is not an nrserviceid.Resolver", p.extension)
	}
	p.resolver = resolver
	return nil
}

func (p *nrServiceID) processTraces(_ context.Context, td ptrace.Traces) (ptrace.Traces, error) {
	td.ResourceSpans().RemoveIf(func(rs ptrace.ResourceSpans) bool {
		if p.attachedOBI(rs.Resource().Attributes()) {
			return true
		}
		p.processResource(rs.Resource().Attributes())
		return false
	})
	return td, nil
}

// Of the metrics, scopes and resources under a kept resource, only those that dropped points leave
// empty are removed; ones that arrived empty stay.
func (p *nrServiceID) processMetrics(_ context.Context, md pmetric.Metrics) (pmetric.Metrics, error) {
	md.ResourceMetrics().RemoveIf(func(rm pmetric.ResourceMetrics) bool {
		if p.attachedOBI(rm.Resource().Attributes()) {
			return true
		}
		name, _, old, obiHit := p.processResource(rm.Resource().Attributes())
		dropPoint := func(attrs pcommon.Map) bool {
			// OBI's target.info carries its identity on the point, whatever the resource holds.
			if obiName, instance, ok := obiKey(attrs); ok {
				if p.resolver.APMAttachedByOBI(obiName, instance) {
					return true
				}
				if newName, hit := p.resolver.ByOBI(obiName, instance); hit {
					renameOBI(attrs, obiName, newName)
				}
			} else if obiHit {
				renameOBI(attrs, old, name)
			}
			return false
		}
		scopes := rm.ScopeMetrics()
		hadScopes := scopes.Len()
		scopes.RemoveIf(func(sm pmetric.ScopeMetrics) bool {
			metrics := sm.Metrics()
			hadMetrics := metrics.Len()
			metrics.RemoveIf(func(m pmetric.Metric) bool { return removePoints(m, dropPoint) })
			return hadMetrics > 0 && metrics.Len() == 0
		})
		return hadScopes > 0 && scopes.Len() == 0
	})
	return md, nil
}

func (p *nrServiceID) processLogs(_ context.Context, ld plog.Logs) (plog.Logs, error) {
	ld.ResourceLogs().RemoveIf(func(rl plog.ResourceLogs) bool {
		if p.attachedOBI(rl.Resource().Attributes()) {
			return true
		}
		p.processResource(rl.Resource().Attributes())
		return false
	})
	return ld, nil
}

// attachedOBI reports whether the resource takes rule 2 and its process has a New Relic APM agent
// attached, whose own data makes OBI's a duplicate. OBI's own exclusion covers OTel SDKs.
func (p *nrServiceID) attachedOBI(attrs pcommon.Map) bool {
	if upid, _ := strAttr(attrs, "upid"); upid != "" {
		return false
	}
	name, instance, ok := obiKey(attrs)
	return ok && p.resolver.APMAttachedByOBI(name, instance)
}

// The eBPF profiler's process.pid is a host PID even beside container.id, so its profiles take only
// the profiler rule: rule 3 would read that PID as container-local.
func (p *nrServiceID) processProfiles(_ context.Context, pd pprofile.Profiles) (pprofile.Profiles, error) {
	pd.ResourceProfiles().RemoveIf(func(rp pprofile.ResourceProfiles) bool {
		attrs := rp.Resource().Attributes()
		var name string
		var hit bool
		profiler := fromProfiler(rp)
		if profiler {
			name, hit = p.byProfiler(rp)
		} else {
			name, hit, _, _ = p.processResource(attrs)
		}
		if hit {
			nameProfile(attrs, name)
			return false
		}
		// The profiler profiles every process; only those the eBPF agent identified are kept.
		return profiler && p.dropUnidentifiedProfiles
	})
	return pd, nil
}

// fromProfiler matches the last path segment of the eBPF profiler's scope name: its command path when
// standalone, go.opentelemetry.io/ebpf-profiler as a collector receiver.
func fromProfiler(rp pprofile.ResourceProfiles) bool {
	for _, sp := range rp.ScopeProfiles().All() {
		if path.Base(sp.Scope().Name()) == ebpfProfiler {
			return true
		}
	}
	return false
}

func (p *nrServiceID) byProfiler(rp pprofile.ResourceProfiles) (string, bool) {
	attrs := rp.Resource().Attributes()
	pid, hasPID := intAttr(attrs, "process.pid")
	start, end, sampled := window(rp)
	if !hasPID || pid < 1 || pid > math.MaxUint32 || !sampled {
		return "", false
	}
	containerID, _ := strAttr(attrs, "container.id")
	return p.resolver.ByProfilerPID(containerID, uint32(pid), executable(attrs), start, end)
}

// window spans every profile under the resource, from the earliest start to the latest end.
func window(rp pprofile.ResourceProfiles) (start, end time.Time, ok bool) {
	for _, sp := range rp.ScopeProfiles().All() {
		for _, prof := range sp.Profiles().All() {
			s := prof.Time().AsTime()
			e := s.Add(time.Duration(prof.DurationNano()))
			if !ok || s.Before(start) {
				start = s
			}
			if !ok || e.After(end) {
				end = e
			}
			ok = true
		}
	}
	return start, end, ok
}

// nameProfile rewrites every string service.name, and adds one when there is none: profiles always
// carry the agent's name, while other signals never gain a service.name.
func nameProfile(attrs pcommon.Map, name string) {
	if _, ok := attrs.Get("service.name"); !ok {
		attrs.PutStr("service.name", name)
		return
	}
	for k, v := range attrs.All() {
		if k == "service.name" && v.Type() == pcommon.ValueTypeStr {
			v.SetStr(name)
		}
	}
}

// processResource applies the first rule whose key the resource carries, and nothing after it: a
// later key is weaker, and a container-local PID retried as a host PID names an unrelated process.
// On a rule 2 hit it also returns OBI's old service.name, for the metric points under the resource.
func (p *nrServiceID) processResource(attrs pcommon.Map) (name string, hit bool, obiOld string, obiHit bool) {
	upid, _ := strAttr(attrs, "upid")
	obiName, obiInstance, isOBI := obiKey(attrs)
	containerID, _ := strAttr(attrs, "container.id")
	pid, hasPID := intAttr(attrs, "process.pid")
	pidOK := pid >= 1 && pid <= math.MaxUint32

	switch {
	case upid != "":
		name, hit = p.resolver.ByUPID(upid)
	case isOBI:
		name, hit = p.resolver.ByOBI(obiName, obiInstance)
		obiHit = hit
	case containerID != "" && hasPID:
		if pidOK {
			name, hit = p.resolver.ByContainerPID(containerID, uint32(pid), executable(attrs))
		}
	case containerID != "":
		name, hit = p.resolver.ByContainer(containerID)
	case hasPID && !hasContainerOrK8sKey(attrs):
		if pidOK {
			host, _ := strAttr(attrs, "host.name")
			name, hit = p.resolver.ByHostPID(host, uint32(pid), executable(attrs))
		}
	}
	if !hit {
		return "", false, "", false
	}

	for k, v := range attrs.All() {
		if v.Type() == pcommon.ValueTypeStr && (k == "service.name" || (upid != "" && k == "appName")) {
			v.SetStr(name)
		}
	}
	if obiHit {
		renameOBI(attrs, obiName, name)
		return name, true, obiName, true
	}
	return name, true, "", false
}

// removePoints removes the data points drop reports true for, and reports whether that emptied the metric.
func removePoints(m pmetric.Metric, drop func(attrs pcommon.Map) bool) bool {
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		dps := m.Gauge().DataPoints()
		had := dps.Len()
		dps.RemoveIf(func(dp pmetric.NumberDataPoint) bool { return drop(dp.Attributes()) })
		return had > 0 && dps.Len() == 0
	case pmetric.MetricTypeSum:
		dps := m.Sum().DataPoints()
		had := dps.Len()
		dps.RemoveIf(func(dp pmetric.NumberDataPoint) bool { return drop(dp.Attributes()) })
		return had > 0 && dps.Len() == 0
	case pmetric.MetricTypeHistogram:
		dps := m.Histogram().DataPoints()
		had := dps.Len()
		dps.RemoveIf(func(dp pmetric.HistogramDataPoint) bool { return drop(dp.Attributes()) })
		return had > 0 && dps.Len() == 0
	case pmetric.MetricTypeExponentialHistogram:
		dps := m.ExponentialHistogram().DataPoints()
		had := dps.Len()
		dps.RemoveIf(func(dp pmetric.ExponentialHistogramDataPoint) bool { return drop(dp.Attributes()) })
		return had > 0 && dps.Len() == 0
	case pmetric.MetricTypeSummary:
		dps := m.Summary().DataPoints()
		had := dps.Len()
		dps.RemoveIf(func(dp pmetric.SummaryDataPoint) bool { return drop(dp.Attributes()) })
		return had > 0 && dps.Len() == 0
	}
	return false
}

// renameOBI is the agent's RenameIdentity: a service.name equal to old becomes name, and a job equal
// to old, or ending in "/"+old, gets name in place of old.
func renameOBI(attrs pcommon.Map, old, name string) {
	for k, v := range attrs.All() {
		if v.Type() != pcommon.ValueTypeStr {
			continue
		}
		switch s := v.Str(); k {
		case "service.name":
			if s == old {
				v.SetStr(name)
			}
		case "job":
			if prefix, ok := strings.CutSuffix(s, old); ok && (prefix == "" || strings.HasSuffix(prefix, "/")) {
				v.SetStr(prefix + name)
			}
		}
	}
}

// obiKey reports OBI's identity: its distro name plus a string service.name and service.instance.id.
func obiKey(attrs pcommon.Map) (name, instance string, ok bool) {
	if distro, _ := strAttr(attrs, "telemetry.distro.name"); distro != obiDistro {
		return "", "", false
	}
	name, ok = strAttr(attrs, "service.name")
	if !ok {
		return "", "", false
	}
	instance, ok = strAttr(attrs, "service.instance.id")
	return name, instance, ok
}

// executable is the confirmation the resolver checks a PID match against.
func executable(attrs pcommon.Map) string {
	if name, _ := strAttr(attrs, "process.executable.name"); name != "" {
		return name
	}
	if p, _ := strAttr(attrs, "process.executable.path"); p != "" {
		return path.Base(p)
	}
	return ""
}

func hasContainerOrK8sKey(attrs pcommon.Map) bool {
	for k := range attrs.All() {
		if strings.HasPrefix(k, "container.") || strings.HasPrefix(k, "k8s.") {
			return true
		}
	}
	return false
}

// strAttr reads the first entry of that key, as pcommon.Map.Get does; ok is false for a non-string.
func strAttr(attrs pcommon.Map, key string) (string, bool) {
	v, found := attrs.Get(key)
	if !found || v.Type() != pcommon.ValueTypeStr {
		return "", false
	}
	return v.Str(), true
}

func intAttr(attrs pcommon.Map, key string) (int64, bool) {
	v, found := attrs.Get(key)
	if !found || v.Type() != pcommon.ValueTypeInt {
		return 0, false
	}
	return v.Int(), true
}

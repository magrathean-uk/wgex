// SPDX-License-Identifier: MIT
// Package contract defines the portable daemon's canonical control messages.
// This JSON representation is not the Swift wire format: the Mac service uses
// binary property lists, and a future bridge would have to translate.
package contract

import (
	"encoding/json"
	"fmt"
	"time"
)

const ProtocolVersion = 8
const MaxFrameSize = 256 * 1024

// MaxSecretFrameSize bounds the entire secret frame body, excluding its length prefix.
// It holds a full profile: 1,024 peers with a public and a preshared key each are
// 64 KiB, and the rest is for the private key, the layout and carrier credentials.
const MaxSecretFrameSize = 128 * 1024
const MaxSubscriptionsPerOwner = 16
const MaxQueuedEvents = 32

type ProfileID string
type RequestID string
type OwnerID string // Derived from authenticated transport credentials, never a request body.
type Generation uint64
type Revision uint64

type Operation string

const (
	Hello                     Operation = "hello"
	InstallProfile            Operation = "installProfile"
	InstallProfileCAS         Operation = "installProfileCAS"
	ProfileRevision           Operation = "profileRevision"
	RemoveProfile             Operation = "removeProfile"
	StartIntent               Operation = "startIntent"
	Stop                      Operation = "stop"
	StopCurrent               Operation = "stopCurrent"
	SelectTransport           Operation = "selectTransport"
	StartCutover              Operation = "startCutover"
	ConfirmCutover            Operation = "confirmCutover"
	AbortCutover              Operation = "abortCutover"
	QuiesceForUnregister      Operation = "quiesceForUnregister"
	SetGlobalSettings         Operation = "setGlobalSettings"
	OpenCaptiveWindow         Operation = "openCaptiveWindow"
	ExtendCaptiveWindow       Operation = "extendCaptiveWindow"
	CloseCaptiveWindow        Operation = "closeCaptiveWindow"
	SubscribeEvents           Operation = "subscribeEvents"
	SetStartBeforeLoginIntent Operation = "setStartBeforeLoginIntent"
	ArmOnDemand               Operation = "armOnDemand"
	DisarmOnDemand            Operation = "disarmOnDemand"
	ReportWiFiNetwork         Operation = "reportWiFiNetwork"
	SecureInstallStatus       Operation = "secureInstallStatus"
	PerformSecureInstall      Operation = "performSecureInstall"
	Status                    Operation = "status"
	StatusTelemetry           Operation = "statusTelemetry"
	ProtectionReasons         Operation = "protectionReasons"
	Statistics                Operation = "statistics"
	Logs                      Operation = "logs"
	Diagnostics               Operation = "diagnostics"
	PrepareForUpdate          Operation = "prepareForUpdate"
	Uninstall                 Operation = "uninstall"
)

// Request payloads are operation-specific JSON objects, never secret material or
// credentials. Presence of ExpectedRevision distinguishes CAS creation from 0.
type Request struct {
	ProtocolVersion    int             `json:"protocolVersion"`
	RequestID          RequestID       `json:"requestID"`
	Operation          Operation       `json:"operation"`
	ExpectedGeneration *Generation     `json:"expectedGeneration,omitempty"`
	UnlessCutoverArmed *bool           `json:"unlessCutoverArmed,omitempty"`
	OnlyCutoverTrial   *string         `json:"onlyCutoverTrial,omitempty"`
	Body               json.RawMessage `json:"body,omitempty"`
}

// SecretRequest is sent by the daemon to an eligible console session.
type SecretRequest struct {
	RequestID RequestID `json:"requestID"`
	ProfileID ProfileID `json:"profileID"`
	Deadline  time.Time `json:"deadline"`
}

type ProfileRef struct {
	ProfileID        ProfileID `json:"profileID"`
	ExpectedRevision *Revision `json:"expectedRevision"`
}
type Registration struct {
	ProfileID ProfileID       `json:"profileID"`
	Owner     OwnerID         `json:"owner"`
	Revision  Revision        `json:"revision"`
	Profile   json.RawMessage `json:"profile"`
}

type ReplyKind string

const (
	ReplyHello                   ReplyKind = "hello"
	ReplyOK                      ReplyKind = "ok"
	ReplyProfileRevision         ReplyKind = "profileRevision"
	ReplyProfileRevisionConflict ReplyKind = "profileRevisionConflict"
	ReplyStarted                 ReplyKind = "started"
	ReplyStatus                  ReplyKind = "status"
	ReplyStatusTelemetry         ReplyKind = "statusTelemetry"
	ReplyProtectionReasons       ReplyKind = "protectionReasons"
	ReplyStatistics              ReplyKind = "statistics"
	ReplyLogs                    ReplyKind = "logs"
	ReplyDiagnostics             ReplyKind = "diagnostics"
	ReplySecureInstall           ReplyKind = "secureInstall"
	ReplyError                   ReplyKind = "error"
)

type Reply struct {
	RequestID RequestID       `json:"requestID"`
	Kind      ReplyKind       `json:"kind"`
	Body      json.RawMessage `json:"body,omitempty"`
	Failure   *Failure        `json:"failure,omitempty"`
}
type HelloInfo struct {
	DaemonVersion      string `json:"daemonVersion"`
	DaemonBuild        int    `json:"daemonBuild"`
	ProtocolVersion    int    `json:"protocolVersion"`
	MinimumClientBuild int    `json:"minimumClientBuild"`
	InstanceID         string `json:"instanceID"`
}
type EventKind string

const (
	EventStatus               EventKind = "status"
	EventSubscriptionLost     EventKind = "subscriptionLost"
	EventStatistics           EventKind = "statistics"
	EventLog                  EventKind = "log"
	EventNeedsSecrets         EventKind = "needsSecrets"
	EventWiFiNetworkRequested EventKind = "wifiNetworkRequested"
)

type Event struct {
	Kind EventKind       `json:"kind"`
	Body json.RawMessage `json:"body,omitempty"`
}
type StatusMeasurement struct {
	InstanceID      string     `json:"instanceID"`
	Sequence        uint64     `json:"sequence"`
	MeasuredAt      time.Time  `json:"measuredAt"`
	ActiveProfileID *ProfileID `json:"activeProfileID,omitempty"`
	Generation      Generation `json:"generation"`
}

// FailureCode uses Swift DaemonFailure's stable integer identities.
type FailureCode int

const (
	MalformedMessage           FailureCode = 1
	MessageTooLarge            FailureCode = 2
	UnsupportedProtocolVersion FailureCode = 3
	NotAuthorised              FailureCode = 4
	ProfileNotFound            FailureCode = 5
	SecretsUnavailable         FailureCode = 6
	DowngradeDetected          FailureCode = 7
	SecureInstallRequired      FailureCode = 8
	ProtectionUnknown          FailureCode = 9
	Recovering                 FailureCode = 10
	MultipleBootProfiles       FailureCode = 11
	Busy                       FailureCode = 12
	RateLimited                FailureCode = 13
	Unauthorised               FailureCode = 14
	HandshakeRequired          FailureCode = 15
	StaleGeneration            FailureCode = 16
	AnotherTunnelActive        FailureCode = 17
	Disconnected               FailureCode = 18
	SubscriptionLimit          FailureCode = 19
	RevisionConflict           FailureCode = 33
	BackendUnavailable         FailureCode = 36
	TimedOut                   FailureCode = 39
	Cancelled                  FailureCode = 41
	HostUnsupportedPlatform    FailureCode = 204
	PortSystem                 FailureCode = 900
	PortNotOwned               FailureCode = 901
	PortTimedOut               FailureCode = 902
	PortNoAnswer               FailureCode = 903
	OnDemandNotConfigured      FailureCode = 860
	UninstallFailed            FailureCode = 870
	CutoverArmed               FailureCode = 880
	CutoverTrialChanged        FailureCode = 881
)

// Failure contains only public fixed or structured values, never adapter text.
type Failure struct {
	Code            FailureCode `json:"code"`
	ProfileID       *ProfileID  `json:"profileID,omitempty"`
	CurrentRevision *Revision   `json:"currentRevision,omitempty"`
	Version         *int        `json:"version,omitempty"`
	Size            *int        `json:"size,omitempty"`
	Trial           *string     `json:"trial,omitempty"`
	Deadline        *time.Time  `json:"deadline,omitempty"`
	Step            string      `json:"step,omitempty"`
	Reason          string      `json:"reason,omitempty"`
}

func (f Failure) Error() string { return fmt.Sprintf("daemon failure %d", f.Code) }

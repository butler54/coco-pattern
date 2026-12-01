package policy

# The Attestation Service's EAR policy, for the Trustee CVM and for each
# Security Operator's Operator Verifier.
#
# Trustee v0.22.0's AS reads two documents out of this policy:
# `trust_claims` (the AR4SI trust vector) and `extensions`. A policy that only
# defines rules named `hardware`/`configuration` — the shape the Red Hat
# build-of-trustee's older AS accepts — silently yields all-zero claims here,
# which is a denial for every request. That is why the map is explicit.
#
# The decisions are the pattern's own: same TDX checks as
# trustee-chart's attestation policy, including its OutOfDate fallback, because
# this lab's Intel TCB carries outstanding advisories and a strict
# `tcb_status == "UpToDate"` rule could never be affirming here.
#
# What it deliberately does NOT check (see the POC report):
#   - Init-Data. The CVM's resource policy binds the workload's exact Init-Data
#     digest and each Operator Policy binds the CVM's, so a second, looser
#     check here would only add noise.
#   - SNP or TPM claims: this deployment is TDX only.

import rego.v1

# AR4SI: 2 affirmative, 3 warning, 33/36/97 "not recognized / unavailable".
default executables := 33
default hardware := 97
default configuration := 36
default file_system := 0
default instance_identity := 0
default runtime_opaque := 0
default storage_opaque := 0
default sourced_data := 0

trust_claims := {
	"executables": executables,
	"hardware": hardware,
	"configuration": configuration,
	"file-system": file_system,
	"instance-identity": instance_identity,
	"runtime-opaque": runtime_opaque,
	"storage-opaque": storage_opaque,
	"sourced-data": sourced_data,
}

extensions := []

# The rules are `else` chains, not independent rules: two definitions that both
# match are a Rego conflict, and the AS fails the whole appraisal with
# "rule conflicts with the following rule" instead of picking one.
#
# Exactly two TCB statuses are accepted, and only alongside a real Intel TDX
# quote whose TD matches the reference value and fresh collateral:
#
#   tier 2 (affirming)  — tcb_status == "UpToDate", fully patched
#   tier 3 (warning)    — tcb_status == "OutOfDate", known advisories, which is
#                         this lab's state
#
# Every other status — "Revoked", "ConfigNeeded", anything unrecognised — falls
# through both rules and stays at the default 97, i.e. denied. The fallback
# therefore degrades to a warning for advisory lag only; it can never affirm a
# revoked or misconfigured platform.
hardware := 2 if {
	input["tdx"].quote.header.tee_type == "81000000"
	input["tdx"].quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	input["tdx"].quote.body.mr_td in query_reference_value("mr_td")
	input["tdx"].tcb_status == "UpToDate"
	input["tdx"].collateral_expiration_status == "0"
} else := 3 if {
	input["tdx"].quote.header.tee_type == "81000000"
	input["tdx"].quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	input["tdx"].quote.body.mr_td in query_reference_value("mr_td")
	input["tdx"].tcb_status == "OutOfDate"
	input["tdx"].collateral_expiration_status == "0"
}

configuration := 2 if {
	input["tdx"].td_attributes.debug == false
	input["tdx"].quote.body.xfam in query_reference_value("xfam")
} else := 3 if {
	# Debug off is the claim that matters; a guest without an xfam reference
	# value is still configuration-trustworthy.
	input["tdx"].td_attributes.debug == false
}

executables := 2 if {
	input["tdx"].quote.body.rtmr_1 in query_reference_value("rtmr_1")
	input["tdx"].quote.body.rtmr_2 in query_reference_value("rtmr_2")
} else := 3 if {
	input["tdx"].quote.body.rtmr_1 in query_reference_value("rtmr_1")
}

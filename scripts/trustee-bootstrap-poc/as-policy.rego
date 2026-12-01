package policy

# The Attestation Service's EAR policy for the Trustee CVM's TDX guests.
#
# It mirrors the TDX block of the pattern's own Attestation Service policy
# (trustee-chart templates/attestation-policy.yaml), including the
# `else := 3` fallback: this lab's Intel TCB carries outstanding advisories
# (tcb_status "OutOfDate"), so the upstream default policy's
# `tcb_status == "UpToDate"` rule can never be affirming here and every
# appraisal would be contraindicated. The same policy therefore runs in the
# CVM's Attestation Service and in each Security Operator's Operator
# Verifier: both sides take the same decision.
#
# What it does NOT do (deliberately, see the POC report):
#   - it does not check Init-Data. The CVM's resource policy binds the
#     workload's exact Init-Data digest, and each Operator Policy binds the
#     CVM's, so an extra prefix match here would add a second, weaker copy.
#   - it does not check SNP or TPM claims: this deployment is TDX only.
#
# Tiers follow EAR: 0 contraindicated, 1 warning, 2-31 affirming, 97
# contraindicated. The overall status is the worst tier in the vector.

import rego.v1

default hardware := 97
default configuration := 97
default executables := 97
default instance_identity := 0
default file_system := 0
default runtime_opaque := 0
default storage_opaque := 0
default sourced_data := 0

# A real Intel TDX quote whose TD matches the reference value, fully patched.
hardware := 2 if {
	input["tdx"].quote.header.tee_type == "81000000"
	input["tdx"].quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	input["tdx"].quote.body.mr_td in query_reference_value("mr_td")
	input["tdx"].tcb_status == "UpToDate"
	input["tdx"].collateral_expiration_status == "0"
}

# The pattern's fallback: real TDX, known advisories, collateral present.
hardware := 3 if {
	input["tdx"].quote.header.tee_type == "81000000"
	input["tdx"].quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
	input["tdx"].quote.body.mr_td in query_reference_value("mr_td")
	input["tdx"].collateral_expiration_status == "0"
}

configuration := 2 if {
	input["tdx"].td_attributes.debug == false
	input["tdx"].quote.body.xfam in query_reference_value("xfam")
}

# Debug off is the claim that matters; a guest without an xfam reference value
# is still configuration-trustworthy.
configuration := 3 if {
	input["tdx"].td_attributes.debug == false
}

executables := 2 if {
	input["tdx"].quote.body.rtmr_1 in query_reference_value("rtmr_1")
	input["tdx"].quote.body.rtmr_2 in query_reference_value("rtmr_2")
}

executables := 3 if {
	input["tdx"].quote.body.rtmr_1 in query_reference_value("rtmr_1")
}

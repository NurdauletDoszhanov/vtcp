// Package oracle implements the severity Oracle mu(s): the non-regression
// check (watermark, hard cutoff, eps deadband over consecutive checks), Linux
// PSI parsing and KubeletPSISource, plus soak, token bucket, circuit breaker
// and Kill Switch primitives with an injectable clock. Everything fails closed.
//
// Hard cutoffs: 5xx rate above Config.Max5xxRate (default 0.05), and memory or
// io psi.full stall fraction above Config.MaxMemFullStall / MaxIOFullStall
// (default 0.0, strict). CPU pressure is deliberately NOT a hard cutoff: on
// shared-kernel nodes (kind) cpu psi.full is permanently > 0 and kernel cgroup
// CPU full is noisy, so it would fail every mutation. CPU some feeds mu only,
// where it is judged by the eps deadband. Stall fractions are derived from the
// delta of the cumulative PSI total over the sampling interval
// (KubeletPSISource.Snapshot + StallFractions).
//
// Samples whose telemetry predates mutation_completed_at are excluded from the
// eps window; the watermark is evaluated on the newest sample.
package oracle

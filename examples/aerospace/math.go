// Package aerospace demonstrates Syubil formal contracts on real aerospace
// math, flight dynamics, and slice-indexing helpers.
package aerospace

import "math"

// Clamp restricts x to [lo, hi], returning lo if x is NaN or infinite.
//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
//syubil:case Clamp(5.0, 0.0, 10.0) == 5.0
//syubil:table Clamp | (-5.0, 0.0, 10.0)->0.0 | (15.0, 0.0, 10.0)->10.0 | (3.5, 0.0, 10.0)->3.5
//syubil:prop forall x in [-20..20]: Clamp(float64(x), 0.0, 10.0) >= 0.0 && Clamp(float64(x), 0.0, 10.0) <= 10.0
func Clamp(x, lo, hi float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

// SafeDiv computes num / den, returning 0 when den is zero.
//syubil:requires finite(num) && finite(den)
//syubil:no_div_zero
//syubil:table SafeDiv | (10.0, 2.0)->5.0 | (10.0, 0.0)->0.0 | (-9.0, 3.0)->-3.0
func SafeDiv(num, den float64) float64 {
	if den == 0 {
		return 0
	}
	return num / den
}

// PrandtlGlauert computes the subsonic compressibility correction factor
// 1 / sqrt(1 - M^2) for M in [0, 0.95].
//syubil:requires finite(mach) && mach >= 0 && mach <= 0.95
//syubil:no_nan
//syubil:no_div_zero
func PrandtlGlauert(mach float64) float64 {
	beta := math.Sqrt(1.0 - mach*mach)
	if beta == 0 {
		return 1.0
	}
	return 1.0 / beta
}

// AngleFromCos returns arccos(c) after clamping c to [-1, 1].
//syubil:requires finite(c)
//syubil:no_nan
func AngleFromCos(c float64) float64 {
	u := Clamp(c, -1.0, 1.0)
	return math.Acos(u)
}

// LogPressureRatio computes ln(p1 / p0) for positive physical pressures (Pa).
//syubil:requires finite(p1) && finite(p0) && p1 >= 1 && p1 <= 1e9 && p0 >= 1 && p0 <= 1e9
//syubil:no_div_zero
//syubil:no_nan
func LogPressureRatio(p1, p0 float64) float64 {
	return math.Log(p1 / p0)
}

// SumStations sums aerodynamic station loads without out-of-bounds indexing.
//syubil:no_oob
//syubil:case SumStations([]float64{1.0, 2.5, 3.5}) == 7.0
//syubil:scenario station_pipeline: loads := []float64{2.0, 4.0, 6.0}; s := SumStations(loads); m := MeanStationRange(loads, 0, 3); assert s == 12.0 && m == 4.0
func SumStations(loads []float64) float64 {
	total := 0.0
	for i := 0; i < len(loads); i++ {
		total += loads[i]
	}
	return total
}

// MeanStationRange computes the average load over [lo, hi) safely.
//syubil:requires 0 <= lo && lo <= hi && hi <= len(loads)
//syubil:no_oob
//syubil:no_div_zero
func MeanStationRange(loads []float64, lo, hi int) float64 {
	window := loads[lo:hi]
	if len(window) == 0 {
		return 0
	}
	sum := 0.0
	for i := range window {
		sum += window[i]
	}
	return sum / float64(len(window))
}

// ReadSensor dereferences an optional sensor reading safely.
//syubil:no_nil
func ReadSensor(val *float64) float64 {
	if val == nil {
		return 0
	}
	return *val
}

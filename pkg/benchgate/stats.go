package benchgate

import (
	"math"
	"sort"
)

// Median returns the median of xs (0 if empty). Does not mutate xs.
func Median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := make([]float64, len(xs))
	copy(cp, xs)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return 0.5 * (cp[mid-1] + cp[mid])
}

// MaxFloat returns the maximum element of xs (0 if empty).
func MaxFloat(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, v := range xs[1:] {
		if v > m {
			m = v
		}
	}
	return m
}

// Mean returns the arithmetic mean of xs (0 if empty).
func Mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range xs {
		sum += v
	}
	return sum / float64(len(xs))
}

// SampleVariance returns the unbiased sample variance (n-1 denominator).
func SampleVariance(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m := Mean(xs)
	ss := 0.0
	for _, v := range xs {
		d := v - m
		ss += d * d
	}
	return ss / float64(len(xs)-1)
}

// WelchTTest computes Welch's unequal-variance two-sample t-test between
// baseline and current samples. It returns (tStat, df, twoTailedP, ok).
// Positive tStat indicates current mean > baseline mean (regression).
func WelchTTest(base, curr []float64) (tStat, df, pValue float64, ok bool) {
	n1 := float64(len(base))
	n2 := float64(len(curr))
	if n1 < 2 || n2 < 2 {
		return 0, 0, 1, false
	}
	m1 := Mean(base)
	m2 := Mean(curr)
	v1 := SampleVariance(base)
	v2 := SampleVariance(curr)

	se2 := v1/n1 + v2/n2
	if se2 <= 0 {
		if m1 == m2 {
			return 0, n1 + n2 - 2, 1, true
		}
		if m2 > m1 {
			return math.Inf(1), n1 + n2 - 2, 0, true
		}
		return math.Inf(-1), n1 + n2 - 2, 0, true
	}

	tStat = (m2 - m1) / math.Sqrt(se2)
	num := se2 * se2
	den := 0.0
	if v1 > 0 {
		den += (v1 / n1) * (v1 / n1) / (n1 - 1)
	}
	if v2 > 0 {
		den += (v2 / n2) * (v2 / n2) / (n2 - 1)
	}
	if den <= 0 {
		df = n1 + n2 - 2
	} else {
		df = num / den
	}
	pValue = studentTTwoTailedP(math.Abs(tStat), df)
	return tStat, df, pValue, true
}

// studentTTwoTailedP computes the exact two-tailed p-value for Student's t
// distribution with df degrees of freedom via the regularized incomplete beta
// function: p = I_{df / (df + t^2)}(df/2, 1/2).
func studentTTwoTailedP(absT, df float64) float64 {
	if math.IsNaN(absT) || math.IsNaN(df) || df <= 0 {
		return 1
	}
	if math.IsInf(absT, 1) {
		return 0
	}
	if absT == 0 {
		return 1
	}
	x := df / (df + absT*absT)
	p := regularizedIncompleteBeta(x, 0.5*df, 0.5)
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}

// regularizedIncompleteBeta computes I_x(a, b) using symmetry and Lentz's
// continued fraction algorithm (zero external deps, double-precision accurate).
func regularizedIncompleteBeta(x, a, b float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	la, _ := math.Lgamma(a)
	lb, _ := math.Lgamma(b)
	lab, _ := math.Lgamma(a + b)
	front := math.Exp(lab - la - lb + a*math.Log(x) + b*math.Log(1-x))
	if x < (a+1)/(a+b+2) {
		return front * betaCF(x, a, b) / a
	}
	return 1.0 - front*betaCF(1-x, b, a)/b
}

func betaCF(x, a, b float64) float64 {
	const (
		maxIter = 200
		eps     = 3e-14
		fpMin   = 1e-300
	)
	qab := a + b
	qap := a + 1
	qam := a - 1
	c := 1.0
	d := 1.0 - qab*x/qap
	if math.Abs(d) < fpMin {
		d = fpMin
	}
	d = 1.0 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		mf := float64(m)
		m2 := 2 * mf
		aa := mf * (b - mf) * x / ((qam + m2) * (a + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1.0 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1.0 / d
		h *= d * c

		aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1.0 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1.0 / d
		del := d * c
		h *= del
		if math.Abs(del-1.0) < eps {
			break
		}
	}
	return h
}

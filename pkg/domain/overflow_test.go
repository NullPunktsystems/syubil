package domain

import (
	"math"
	"testing"
)

func TestCheckIntOverflowDomain(t *testing.T) {
	t.Run("int64_add_overflow_witness", func(t *testing.T) {
		a := BigIntervalFromInt(IntTop(), IntTypeInt64)
		b := BigIntervalFromInt(IntTop(), IntTypeInt64)
		res := CheckIntAddOverflow(a, b, IntTypeInt64)
		if res.Safe {
			t.Fatal("expected overflow for unbounded int64 + int64")
		}
		if res.WitnessA != "MaxInt64" || res.WitnessB != "1" {
			t.Fatalf("expected (MaxInt64, 1), got (%s, %s)", res.WitnessA, res.WitnessB)
		}
	})

	t.Run("uint32_sub_underflow_witness", func(t *testing.T) {
		a := BigIntervalFromInt(IntTypeUint32.DefaultIntInterval(), IntTypeUint32)
		b := BigIntervalFromInt(IntTypeUint32.DefaultIntInterval(), IntTypeUint32)
		res := CheckIntSubOverflow(a, b, IntTypeUint32)
		if res.Safe {
			t.Fatal("expected underflow for unbounded uint32 - uint32")
		}
		if res.WitnessA != "0" || res.WitnessB != "1" {
			t.Fatalf("expected (0, 1), got (%s, %s)", res.WitnessA, res.WitnessB)
		}
	})

	t.Run("uint64_add_overflow", func(t *testing.T) {
		a := BigIntervalFromInt(IntTypeUint64.DefaultIntInterval(), IntTypeUint64)
		b := BigIntervalFromInt(IntConst(1), IntTypeUint64)
		res := CheckIntAddOverflow(a, b, IntTypeUint64)
		if res.Safe {
			t.Fatal("expected overflow for MaxUint64 + 1")
		}
		if res.WitnessA != "MaxUint64" || res.WitnessB != "1" {
			t.Fatalf("expected (MaxUint64, 1), got (%s, %s)", res.WitnessA, res.WitnessB)
		}
	})

	t.Run("int32_mul_safe_and_unsafe", func(t *testing.T) {
		safeA := BigIntervalFromInt(IntRange(0, 1000), IntTypeInt32)
		safeB := BigIntervalFromInt(IntRange(0, 1000), IntTypeInt32)
		if res := CheckIntMulOverflow(safeA, safeB, IntTypeInt32); !res.Safe {
			t.Fatalf("expected safe 1000*1000 in int32, got %+v", res)
		}
		bigA := BigIntervalFromInt(IntRange(0, 100000), IntTypeInt32)
		bigB := BigIntervalFromInt(IntRange(0, 100000), IntTypeInt32)
		if res := CheckIntMulOverflow(bigA, bigB, IntTypeInt32); res.Safe {
			t.Fatal("expected overflow for 100000*100000 in int32")
		}
	})

	t.Run("narrowing_casts", func(t *testing.T) {
		x64 := BigIntervalFromInt(IntTop(), IntTypeInt64)
		r1 := CheckIntCastOverflow(x64, IntTypeInt32)
		if r1.Safe {
			t.Fatal("expected narrowing int64 -> int32 to fail")
		}
		if r1.WitnessA != "-2147483649" {
			t.Fatalf("expected -2147483649 witness, got %s", r1.WitnessA)
		}
		r2 := CheckIntCastOverflow(x64, IntTypeUint32)
		if r2.Safe || r2.WitnessA != "-1" {
			t.Fatalf("expected -1 witness for int64 -> uint32, got %+v", r2)
		}
		bounded := BigIntervalFromInt(IntRange(0, math.MaxInt32), IntTypeInt64)
		if r3 := CheckIntCastOverflow(bounded, IntTypeInt32); !r3.Safe {
			t.Fatalf("expected safe cast for [0, MaxInt32] -> int32, got %+v", r3)
		}
	})
}

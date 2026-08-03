package main

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"net/netip"
)

func generateAddresses(prefix netip.Prefix, count int, rng *rand.Rand) ([]netip.Addr, error) {
	start, available := usableRange(prefix)
	if available != 0 && uint64(count) > available {
		return nil, fmt.Errorf("prefix %s has only %d usable addresses, requested %d", prefix, available, count)
	}

	addresses := make([]netip.Addr, 0, count)
	for i := 0; i < count; i++ {
		addr, err := addressAt(prefix, start+uint64(i))
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, addr)
	}
	rng.Shuffle(len(addresses), func(i, j int) {
		addresses[i], addresses[j] = addresses[j], addresses[i]
	})
	return addresses, nil
}

func randomAddress(prefix netip.Prefix, rng *rand.Rand) (netip.Addr, error) {
	start, available := usableRange(prefix)
	var offset uint64
	switch {
	case available == 1:
		offset = start
	case available > 1:
		offset = start + rng.Uint64()%available
	default:
		// available == 0 means the prefix contains more addresses than uint64
		// can represent. Varying the low 64 bits is sufficient for this PoC.
		offset = rng.Uint64()
		if offset == 0 {
			offset = 1
		}
	}
	return addressAt(prefix, offset)
}

// usableRange returns the first offset and number of addresses. A count of zero
// means that the prefix contains more than math.MaxUint64 addresses.
func usableRange(prefix netip.Prefix) (uint64, uint64) {
	bits := 32
	if prefix.Addr().Is6() {
		bits = 128
	}
	hostBits := bits - prefix.Bits()
	if hostBits == 0 {
		return 0, 1
	}
	if hostBits >= 64 {
		if prefix.Addr().Is6() {
			return 1, 0
		}
	}
	count := uint64(1) << hostBits
	if prefix.Addr().Is4() && hostBits >= 2 {
		return 1, count - 2 // avoid IPv4 network and broadcast addresses
	}
	if prefix.Addr().Is6() {
		return 1, count - 1
	}
	return 0, count
}

func addressAt(prefix netip.Prefix, offset uint64) (netip.Addr, error) {
	base := prefix.Masked().Addr()
	baseBytes := base.AsSlice()
	value := new(big.Int).SetBytes(baseBytes)
	value.Add(value, new(big.Int).SetUint64(offset))

	encoded := value.Bytes()
	width := 16
	if base.Is4() {
		width = 4
	}
	if len(encoded) > width {
		return netip.Addr{}, fmt.Errorf("address offset %d exceeds prefix %s", offset, prefix)
	}
	padded := make([]byte, width)
	copy(padded[width-len(encoded):], encoded)

	var addr netip.Addr
	var ok bool
	if width == 4 {
		addr, ok = netip.AddrFromSlice(padded)
	} else {
		addr, ok = netip.AddrFromSlice(padded)
	}
	if !ok || !prefix.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("generated address %s is outside prefix %s", addr, prefix)
	}
	return addr, nil
}

func macFromAddress(addr netip.Addr, discriminator byte) [6]byte {
	mac := [6]byte{0x02, 0, 0, 0, 0, discriminator}
	if addr.Is4() {
		v := addr.As4()
		copy(mac[1:5], v[:])
		return mac
	}
	v := addr.As16()
	mac[1] = v[11]
	mac[2] = v[12]
	mac[3] = v[13]
	mac[4] = v[14]
	mac[5] ^= v[15]
	return mac
}

func uint16Bytes(value uint16) []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, value)
	return buf
}

// Package transport defines the Transport interface — the substrate over
// which encrypted ГРАНЬ/1 packets travel. Implementations live in
// sub-packages: rawudp, rawtcp, reality, wstls. The crypto core is
// agnostic to which substrate is used.
package transport

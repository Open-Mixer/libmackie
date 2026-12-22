# SPDX-License-Identifier: GPL-3.0-or-later
# libmackie, the Mackie Control (MCU) protocol of motorised MIDI control surfaces such as the
# Behringer X-Touch, as a codec with no I/O.
Name:           libmackie
Version:        0.2.1
# The soname's major. rpm derives this package's provides and every consumer's requires from
# it. It copies MACKIE_ABI of include/mackie/protocol.h, and tests/conformance-packaging.sh (in
# make test) refuses a copy that disagrees.
%global abi 0
Release:        %{?omx_build}%{!?omx_build:1}%{?dist}
Summary:        Encode and decode the Mackie Control protocol of MIDI control surfaces

License:        GPL-3.0-or-later
URL:            https://github.com/Open-Mixer/libmackie
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  git-core
BuildRequires:  pkgconf-pkg-config

%description
libmackie speaks Mackie Control (MCU), the MIDI protocol of motorised control surfaces such
as the Behringer X-Touch: motor faders, buttons and their lamps, V-Pots and their LED rings,
meters, the scribble strips and their backlights, the seven-segment displays, the jog wheel
and the host-connection handshake.
Its documentation is on openmixer.org.

It is a codec and nothing else: pure functions over byte buffers, with no MIDI port, no
clock, no thread and no allocation. The host carries the bytes over whatever MIDI transport
it already owns.

%package devel
Summary:        Development files for libmackie
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description devel
Headers and the pkg-config file (mackie) for building programs that drive a Mackie
Control surface.
Its documentation is on openmixer.org.

%prep
%autosetup -n %{name}-%{version}

%build
%make_build CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}" shared

%install
# not %%make_install: it names the `install` target (the static archive) as well
make DESTDIR=%{buildroot} PREFIX=%{_prefix} LIBDIR=%{_libdir} INCDIR=%{_includedir} install-shared

%check
make CFLAGS="%{optflags}" test

%files
%license LICENSE
%doc README.md
%{_libdir}/libmackie.so.%{version}
%{_libdir}/libmackie.so.%{abi}

%files devel
%license LICENSE
%doc README.md
%dir %{_includedir}/mackie
%{_includedir}/mackie/*.h
%{_libdir}/libmackie.so
%{_libdir}/pkgconfig/mackie.pc

%changelog
* Tue Dec 22 2026 Pau Aliagas <linuxnow@gmail.com> - 0.2.1-1
- A contract ratchet gate: every function a change touches states its PRE
  and POST and checks both.

* Mon Dec 14 2026 Pau Aliagas <linuxnow@gmail.com> - 0.2.0-1
- The naming standard: the headers say what they hold, <mackie/protocol.h>
  and <mackie/codec.h>.
- The pkg-config file is mackie.
- An incompatible change for a consumer, which spells the new names; the
  soname stays at 0.

* Thu Nov 05 2026 Pau Aliagas <linuxnow@gmail.com> - 0.1.2-1
- The fuzz harnesses follow the OSS Verify build contract: every property
  check names the one-line change that breaks it and the seed that catches
  it.
- No change to the library or its ABI.

* Wed Nov 04 2026 Pau Aliagas <linuxnow@gmail.com> - 0.1.1-1
- The packages install their licence and a short README and no other markdown.
- The shared FreeMixer/.github checks; no copy is kept here (#4).
- No change to the library or its ABI.

* Thu Oct 29 2026 Pau Aliagas <linuxnow@gmail.com> - 0.1.0-1
- First release: the Mackie Control codec ported from the TypeScript X-Touch
  adapter, byte for byte: faders, buttons and lamps, V-Pots and rings, the jog
  wheel, meters, scribble strips and backlights, the seven-segment displays,
  the device reset and the host-connection handshake. Held to golden bytes
  generated from the TypeScript encoders and to the handshake captured live
  on an X-Touch.

# Maintainer: ThatByteGuy <213566597+ThatByteGuy@users.noreply.github.com>
pkgname=lar
pkgver=0.3.0
pkgrel=1
pkgdesc="Security-first AUR helper: analyzes untrusted build instructions before execution"
arch=('x86_64' 'aarch64')
url="https://github.com/ThatByteGuy/LAR"
license=('Apache-2.0')
depends=('gcc-libs' 'pacman')
makedepends=('cargo')
# The release tarball only exists once the version is tagged and pushed;
# refresh the checksum with `updpkgsums` before submitting to the AUR
# (AUR rejects SKIP for release-sourced packages).
source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/v$pkgver.tar.gz")
sha256sums=('SKIP')

build() {
	cd "LAR-$pkgver"
	export RUSTUP_TOOLCHAIN=stable
	export CARGO_TARGET_DIR="$srcdir/LAR-$pkgver/target"
	cargo build --release --locked
}

check() {
	cd "LAR-$pkgver"
	export RUSTUP_TOOLCHAIN=stable
	export CARGO_TARGET_DIR="$srcdir/LAR-$pkgver/target"
	cargo test --locked
}

package() {
	cd "LAR-$pkgver"
	install -Dm755 "target/release/$pkgname" -t "$pkgdir/usr/bin"
	install -Dm644 LICENSE -t "$pkgdir/usr/share/licenses/$pkgname"
	install -Dm644 README.md -t "$pkgdir/usr/share/doc/$pkgname"
}
# Go Modules Migration Plan for sbcli

## Migration Status: PREPARED
**Date**: 2026-05-07  
**Branch**: migrate-to-go-modules  
**Current State**: Go module initialized, pending dependency resolution

## Current Project Analysis

### Dependencies from Gopkg.toml/Gopkg.lock:
1. **github.com/automationbroker/bundle-lib** (master branch)
2. **github.com/spf13/cobra** v0.0.2
3. **Transitive dependencies** (from Gopkg.lock analysis):
   - github.com/Masterminds/semver v1.4.2
   - github.com/PuerkitoBio/purell
   - github.com/coreos/etcd/client (needs migration)
   - github.com/coreos/bbolt → go.etcd.io/bbolt
   - github.com/dgrijalva/jwt-go → github.com/golang-jwt/jwt

### Module Path
- **Correct module path**: `github.com/automationbroker/sbcli`
- **Go version**: 1.22.3

## Migration Steps Completed

1. ✅ Created migration branch: `migrate-to-go-modules`
2. ✅ Initialized Go module: `go mod init github.com/automationbroker/sbcli`
3. ✅ Set Go version directive to 1.22.3

## Migration Steps Pending Go Installation

### Phase 1: Dependency Resolution

```bash
# Add replace directive for bbolt migration
go mod edit -replace=github.com/coreos/bbolt=go.etcd.io/bbolt@v1.3.10

# Add replace directive for jwt-go security fix
go mod edit -replace=github.com/dgrijalva/jwt-go=github.com/golang-jwt/jwt/v4@v4.5.1

# Handle gRPC naming package deprecation (if needed)
go mod edit -replace=google.golang.org/grpc/naming=google.golang.org/grpc@v1.81.0

# Populate dependencies from Gopkg.lock
go mod tidy
```

### Phase 2: Import Path Updates

Check and update these import statements in source files:

```bash
# Update bbolt imports
find . -name '*.go' -exec sed -i 's|"github.com/coreos/bbolt"|"go.etcd.io/bbolt"|g' {} +

# Update jwt imports
find . -name '*.go' -exec sed -i 's|"github.com/dgrijalva/jwt-go"|"github.com/golang-jwt/jwt/v4"|g' {} +

# Update any other deprecated package imports
goimports -w .
```

### Phase 3: Version Compatibility

Key dependencies to verify:
- **spf13/cobra**: Currently v0.0.2, latest is v1.8+
- **automationbroker/bundle-lib**: Tracking master branch
- **etcd client**: May need significant updates for v3 API

### Phase 4: Testing and Verification

```bash
# Build verification
go build ./...

# Test execution
go test ./...

# Static analysis
go vet ./...

# Module verification
go mod verify

# Ensure tidy
go mod tidy
git diff go.mod go.sum
```

### Phase 5: Vendor Strategy

**Recommendation**: Keep vendoring for this enterprise project

```bash
# Regenerate vendor directory
go mod vendor

# Update Makefile to use vendor
sed -i 's/dep ensure/go mod vendor/g' Makefile
```

### Phase 6: CI/CD Updates

Update the Makefile:
```makefile
# Replace dep commands
deps:
	go mod download
	go mod verify

vendor:
	go mod vendor

build:
	go build -mod=vendor ./...

test:
	go test -mod=vendor ./...
```

### Phase 7: Cleanup

```bash
# Remove dep files
git rm Gopkg.toml Gopkg.lock

# Commit migration
git add .
git commit -m "Migrate from dep to Go modules

- Initialize Go module for github.com/automationbroker/sbcli
- Add replace directives for deprecated packages
- Update vendor directory
- Remove Gopkg.toml and Gopkg.lock
- Update build scripts"
```

## Known Issues and Solutions

### 1. Package Migrations Required

| Old Package | New Package | Reason |
|------------|-------------|---------|
| `github.com/coreos/bbolt` | `go.etcd.io/bbolt` | Package moved |
| `github.com/dgrijalva/jwt-go` | `github.com/golang-jwt/jwt/v4` | Security vulnerability |
| `google.golang.org/grpc/naming` | Deprecated | Use service discovery |

### 2. Version Upgrades Needed

- **cobra**: v0.0.2 → v1.8+ (breaking changes possible)
- **etcd client**: May need v3 API migration

### 3. Import Path Updates

After dependency resolution, scan for and update these patterns:
```bash
# Search for old import patterns
grep -r "github.com/coreos/bbolt" --include="*.go" .
grep -r "github.com/dgrijalva/jwt-go" --include="*.go" .
```

## Post-Migration Verification

1. **Build success**: `go build ./...`
2. **Test success**: `go test ./...`
3. **No regressions**: Compare binary behavior
4. **Dependency audit**: `go list -m all`
5. **Security scan**: `govulncheck ./...`

## Files Modified

- ✅ `go.mod` - Created with module declaration
- 🔄 `go.sum` - Pending dependency resolution
- 🔄 `vendor/` - Needs regeneration
- 🔄 `Makefile` - Needs dep → modules update
- 🔄 Source files - Pending import updates

## Next Steps

1. Install Go 1.22.3+
2. Execute Phase 1-7 steps above
3. Test thoroughly
4. Submit PR for review
5. Update documentation

---

**Note**: This migration preserves the existing functionality while modernizing the dependency management system. The project will be compatible with modern Go tooling after completion.

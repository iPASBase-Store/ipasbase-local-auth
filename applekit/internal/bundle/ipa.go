package bundle

// PortableManifestFilename is the root ZIP entry storing account-neutral FairPlay recipes.
const (
	PortableManifestFilename = "AppleseumManifest.json"
	// TvosIncompatibleMetadataKey is stripped from tvOS iTunesMetadata.plist so Apple Configurator accepts the IPA.
	TvosIncompatibleMetadataKey = "softwareSupportedDeviceIds"
)

// AccountMetadataKeys are iTunesMetadata.plist keys identifying the purchasing account.
var AccountMetadataKeys = []string{
	"appleId",
	"apple-id",
	"AppleID",
	"userName",
	"UserName",
	"com.apple.iTunesStore.downloadInfo",
	"downloadInfo",
	"dsPersonId",
	"dsid",
	"purchaser",
	"purchaseDate",
	"storeCohort",
}

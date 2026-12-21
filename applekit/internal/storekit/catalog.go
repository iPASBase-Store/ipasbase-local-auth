package storekit

import (
	"context"
	"errors"
)

func (s *Session) DelistedIosApps(ctx context.Context) ([]Purchase, error) {
	apps, err := s.CatalogWithOptions(ctx, CatalogOptions{}, nil)
	if err != nil {
		return nil, err
	}
	out := []Purchase{}
	for _, app := range apps {
		if app.Delisted {
			out = append(out, Purchase{
				Id:         app.Id,
				Name:       app.Name,
				Kind:       "iOS App",
				Date:       app.PurchasedAt,
				ArtworkUrl: app.ArtworkUrl,
			})
		}
	}
	return out, nil
}

func appIds(purchases []Purchase) []int64 {
	ids := make([]int64, len(purchases))
	for i, p := range purchases {
		ids[i] = p.Id
	}
	return ids
}

type CatalogApp struct {
	PurchasedAt string
	Size        *int64
	ArtworkUrl  string
	Id          int64
	Name        string
	Delisted    bool
}

// CatalogOptions configures cached platform hints when building the catalog.
// KnownIos maps previously classified MacApp IDs (true = iOS, false = non-iOS).
// OnPlatformResolved is invoked for each newly resolved definitive MacApp verdict.
type CatalogOptions struct {
	KnownIos           map[int64]bool
	OnPlatformResolved func(appId int64, isIos bool)
}

func (s *Session) Catalog(ctx context.Context, progress func(float64)) ([]CatalogApp, error) {
	return s.CatalogWithOptions(ctx, CatalogOptions{}, progress)
}

func (s *Session) CatalogWithOptions(ctx context.Context, options CatalogOptions, progress func(float64)) ([]CatalogApp, error) {
	report := func(value float64) {
		if progress != nil {
			progress(value)
		}
	}

	report(0)
	owned, err := s.listCatalogPurchases(ctx, func(value float64) { report(value * 0.6) })
	if err != nil {
		return nil, err
	}
	candidates := make([]Purchase, 0, len(owned))
	for _, p := range owned {
		if p.needsIosCheck {
			if known, ok := options.KnownIos[p.Id]; ok {
				if !known {
					continue
				}
				p.needsIosCheck = false
			}
		}
		candidates = append(candidates, p)
	}

	listings := map[int64]storeApp{}
	if len(candidates) > 0 {
		listings, err = lookupStoreApps(ctx, s.Client, CountryFromStorefront(s.Account.StoreFront), appIds(candidates), func(value float64) { report(60 + value*0.25) })
		if err != nil {
			return nil, err
		}
	} else {
		report(85)
	}

	keep := make([]bool, len(candidates))
	var unresolved []int
	notify := func(appId int64, isIos bool) {
		if options.OnPlatformResolved != nil {
			options.OnPlatformResolved(appId, isIos)
		}
	}
	for i, p := range candidates {
		if !p.needsIosCheck {
			keep[i] = true
			continue
		}
		listing, listed := listings[p.Id]
		if listed && listing.Kind == "software" {
			keep[i] = true
			notify(p.Id, true)
		} else if listed && listing.Kind == "mac-software" {
			keep[i] = false
			notify(p.Id, false)
		} else {
			unresolved = append(unresolved, i)
		}
	}

	if len(unresolved) > 0 && s.amd.Bag.DownloadURL != "" {
		kb, err := s.kbsync(ctx)
		if err != nil {
			return nil, err
		}
		for n, idx := range unresolved {
			p := candidates[idx]
			isIos, definitive, err := s.probeIosDownload(ctx, p.Id, kb)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, ErrSessionExpired) {
					return nil, err
				}
			} else if definitive {
				notify(p.Id, isIos)
				keep[idx] = isIos
			}
			report(85 + 15*float64(n+1)/float64(len(unresolved)))
		}
	} else {
		report(100)
	}

	apps := make([]CatalogApp, 0, len(candidates))
	for i, p := range candidates {
		if !keep[i] {
			continue
		}
		listing, listed := listings[p.Id]
		app := CatalogApp{
			Id:          p.Id,
			Name:        p.Name,
			PurchasedAt: p.Date,
			ArtworkUrl:  p.ArtworkUrl,
			Delisted:    !listed,
			Size:        listing.Size,
		}
		if listing.ArtworkUrl != "" {
			app.ArtworkUrl = listing.ArtworkUrl
		}
		apps = append(apps, app)
	}
	return apps, nil
}

package app

import (
	"context"
	"errors"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

var errDecoysNotReady = errors.New("app: decoys from the page are not ready yet")

func (d *serverDesk) PlaceDecoys(context.Context, dashboard.DecoyRequest) error {
	return errDecoysNotReady
}

func (d *serverDesk) TestDecoy(context.Context, string) (dashboard.DecoyTest, error) {
	return dashboard.DecoyTest{}, errDecoysNotReady
}

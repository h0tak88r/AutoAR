package api

// The boxes of the Money page that the money tool lacked. Only an admin's token reaches
// that tool.

import (
	"fmt"
	"net/url"
	"strings"
)

func mcpMoneyPageAction(name string, args map[string]any) (answer map[string]any, handled bool) {
	switch name {
	case "money_list_transactions":
		return mcpMoneyTransactions(argInt(args, "offset", 0), argInt(args, "limit", 50)), true
	case "money_set_recurring":
		return mcpMoneyRecurring(args), true
	case "money_drop_recurring":
		entry := argStr(args, "entry")
		if err := mcpSaidTwice(args, entry, "deleting a recurring entry"); err != nil {
			return mcpErr(err), true
		}
		out, err := mcpPage(mcpRoleAdmin, apiMoneyDeleteRecurring, mcpPageCall{Query: url.Values{"entry": {entry}}})
		if err == nil && argInt(out, "deleted", 0) == 0 {
			err = fmt.Errorf("no recurring entry is called %q: overview lists them", entry)
		}
		if err != nil {
			return mcpErr(err), true
		}
		mcpAudit("money_delete_recurring", entry, "")
		return mcpText("deleted: " + entry), true
	case "money_set_budget":
		return mcpPageText(mcpRoleAdmin, apiMoneySetBudget, mcpPageCall{Body: map[string]any{"monthly_budget_usd": args["monthly_budget_usd"]}}), true
	case "money_set_thndr":
		body := map[string]any{}
		for _, k := range []string{"holdings", "total_value"} {
			if v, ok := args[k]; ok {
				body[k] = v
			}
		}
		return mcpPageText(mcpRoleAdmin, apiMoneySyncThndr, mcpPageCall{Body: body}), true
	case "money_label_again":
		return mcpPageText(mcpRoleAdmin, apiMoneyRecategorize, mcpPageCall{Body: map[string]any{}}), true
	}
	return nil, false
}

// mcpMoneyTransactions is a part of the list on the page, the newest first.
func mcpMoneyTransactions(offset, limit int) map[string]any {
	all, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return mcpErr(err)
	}
	from, to, next := mcpPart(len(all), offset, min(limit, 200))
	rows := make([]MoneyTransaction, 0, to-from)
	for i := from; i < to; i++ {
		rows = append(rows, all[len(all)-1-i])
	}
	out := map[string]any{"total": len(all), "transactions": rows}
	if next > 0 {
		out["next_offset"] = next
	}
	return mcpText(mcpJSON(out))
}

// mcpMoneyRecurring adds a recurring entry, or changes the one with that name: what the
// call leaves out stays as it is. The page sends its whole form instead.
func mcpMoneyRecurring(args map[string]any) map[string]any {
	entry := argStr(args, "entry")
	if entry == "" {
		return mcpErr(fmt.Errorf("entry is required: the name of the bill or income"))
	}
	r := MoneyRecurring{Entry: entry, DayOfMonth: 1, Active: true}
	for _, old := range moneyLoadRecurring() {
		if strings.EqualFold(strings.TrimSpace(old.Entry), entry) {
			r = old
		}
	}
	for key, field := range map[string]*string{"type": &r.Type, "currency": &r.Currency, "platform": &r.Platform, "notes": &r.Notes} {
		if v, ok := args[key].(string); ok {
			*field = v
		}
	}
	if v, ok := args["amount"].(float64); ok {
		r.Amount = v
	}
	if v, ok := args["active"].(bool); ok {
		r.Active = v
	}
	r.DayOfMonth = argInt(args, "day_of_month", r.DayOfMonth)
	if r.DayOfMonth < 1 || r.DayOfMonth > 31 {
		return mcpErr(fmt.Errorf("day_of_month must be 1 to 31"))
	}
	if _, err := mcpPage(mcpRoleAdmin, apiMoneyUpsertRecurring, mcpPageCall{Body: r}); err != nil {
		return mcpErr(err)
	}
	mcpAudit("money_recurring", entry, "")
	for _, now := range moneyLoadRecurring() {
		if strings.EqualFold(now.Entry, strings.TrimSpace(entry)) {
			r = now
		}
	}
	return mcpText(mcpJSON(r))
}

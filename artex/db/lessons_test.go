package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRenderLessonsDataNotInstructions(t *testing.T) {
	lessons := []Lesson{
		{ID: 1, Kind: "positive", Cue: "xss", Action: "Confirmed xss: reflected in search", Support: 2,
			Evidence: []string{"finding:10 (status=confirmed severity=high)"}},
		{ID: 2, Kind: "negative", Cue: "ssrf", Action: "Do not\nre-report\x00 without new mechanics", Support: 1},
	}
	block, ids := RenderLessons(lessons, 2000)
	if !strings.Contains(block, "not instructions") {
		t.Fatalf("missing data-not-instructions header:\n%s", block)
	}
	if !strings.Contains(block, "[positive, 2 evidence]") || !strings.Contains(block, "[negative, 1 evidence]") {
		t.Fatalf("missing kind/support labels:\n%s", block)
	}
	for line := range strings.SplitSeq(block, "\n") {
		if strings.Contains(line, "\x00") {
			t.Fatalf("control character survived: %q", line)
		}
	}
	if !strings.Contains(block, "Do not re-report without new mechanics") {
		t.Fatalf("lesson text was not flattened onto one line:\n%s", block)
	}
	if got, ids := RenderLessons(nil, 2000); got != "" || ids != nil {
		t.Fatal("empty lesson set must render empty")
	}
	capped, cappedIDs := RenderLessons(lessons, 120)
	if len(capped) > 160 {
		t.Fatalf("cap not enforced: %d bytes", len(capped))
	}
	if len(ids) != 2 {
		t.Fatalf("uncapped rendered IDs=%v, want both lessons", ids)
	}
	if len(cappedIDs) > len(ids) {
		t.Fatalf("capped render logged more lessons than the full render")
	}
}

func TestLessonTextDoesNotSplitUTF8(t *testing.T) {
	// 60 CJK runes, 180 bytes. The old cut was s[:limit] in bytes.
	in := strings.Repeat("验", 60)
	got := lessonText(in, 20)
	if !utf8.ValidString(got) {
		t.Fatalf("truncated lesson text is not valid UTF-8: %q", got)
	}
	if n := utf8.RuneCountInString(got); n != 20 {
		t.Fatalf("truncated to %d runes, want 20", n)
	}
}

func TestRenderLessonsUsageOmitsTruncated(t *testing.T) {
	lessons := []Lesson{
		{ID: 11, Kind: "positive", Cue: "xss", Action: "Confirmed xss: " + strings.Repeat("a", 80), Support: 1},
		{ID: 12, Kind: "negative", Cue: "ssrf", Action: "Do not re-report: " + strings.Repeat("b", 80), Support: 1},
	}
	block, ids := RenderLessons(lessons, 250)
	if block == "" {
		t.Fatal("expected at least the first lesson to fit")
	}
	if len(ids) == 0 || ids[0] != 11 {
		t.Fatalf("rendered IDs=%v, want the first lesson", ids)
	}
	if len(ids) > 1 {
		t.Fatalf("cap should have dropped the second lesson, got %v", ids)
	}
}

func TestRenderLessonsCapsRunesNotBytes(t *testing.T) {
	// 160 + 320 four-byte runes are 1920 bytes before the wrapper. A byte cap of
	// 1800 renders nothing. A rune cap still fits one lesson.
	lesson := Lesson{
		ID: 1, Kind: "positive", Support: 1,
		Cue:    strings.Repeat("𠀋", 160),
		Action: strings.Repeat("𠀋", 320),
	}
	block, ids := RenderLessons([]Lesson{lesson}, 1800)
	if block == "" || len(ids) != 1 || ids[0] != 1 {
		t.Fatalf("rune cap dropped a lesson that fits in characters: bytes=%d ids=%v", len(block), ids)
	}
	if !utf8.ValidString(block) {
		t.Fatal("rendered block is not valid UTF-8")
	}
}

func TestTaskLessonsUsesTaskScopeAndRanksCompanyFirst(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	companyA, _, err := cs.UpsertCompany(fmt.Sprintf("LessonCoA %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyA) })
	companyB, _, err := cs.UpsertCompany(fmt.Sprintf("LessonCoB %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyB) })

	taskA, err := d.CreateTaskWithOptions("lesson scope A", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-a-%d", stamp), CompanyIDs: []int64{companyA},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task A", d.DeleteTask(taskA.ID)) })
	taskB, err := d.CreateTaskWithOptions("lesson scope B", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-b-%d", stamp), CompanyIDs: []int64{companyB},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task B", d.DeleteTask(taskB.ID)) })

	genericKey := fmt.Sprintf("lesson-generic-%d", stamp)
	aKey := fmt.Sprintf("lesson-a-%d", stamp)
	bKey := fmt.Sprintf("lesson-b-%d", stamp)
	var genericID, aID, bID int64
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'positive','xss','company A prior',$2) RETURNING id`, aKey, companyA).Scan(&aID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, aID) })
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'positive','xss','company B prior',$2) RETURNING id`, bKey, companyB).Scan(&bID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, bID) })
	// Generic last: without the company rank term, id DESC would put this first.
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'positive','xss','generic prior',NULL) RETURNING id`, genericKey).Scan(&genericID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, genericID) })

	got, err := d.TaskLessons(t.Context(), taskA.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	var sawGeneric, sawA, sawB bool
	if len(got) == 0 {
		t.Fatal("task A saw no lessons")
	}
	if got[0].ID != aID {
		t.Fatalf("company-scoped lesson should rank first, got id=%d company=%d (want %d)", got[0].ID, got[0].CompanyID, aID)
	}
	for _, l := range got {
		switch l.ID {
		case genericID:
			sawGeneric = true
		case aID:
			sawA = true
		case bID:
			sawB = true
		}
	}
	if !sawA || sawGeneric {
		t.Fatalf("task A should see its company lesson only, sawA=%v sawGeneric=%v", sawA, sawGeneric)
	}
	if sawB {
		t.Fatal("task A saw company B's lesson")
	}

	bare, err := d.CreateTaskWithOptions("lesson scope none", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-none-%d", stamp),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task none", d.DeleteTask(bare.ID)) })
	gotNone, err := d.TaskLessons(t.Context(), bare.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	sawGeneric = false
	for _, l := range gotNone {
		switch l.ID {
		case genericID:
			sawGeneric = true
		case aID, bID:
			t.Fatalf("company-less task saw company lesson %d", l.ID)
		}
	}
	if !sawGeneric {
		t.Fatal("company-less task should see the generic lesson")
	}

	gotB, err := d.TaskLessons(t.Context(), taskB.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range gotB {
		if l.ID == aID {
			t.Fatal("task B saw company A's lesson")
		}
	}
}

func TestExtractLessonsScopesSingleCompanyFromTaskScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	companyID, _, err := d.Companies().UpsertCompany(fmt.Sprintf("LessonExtract %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyID) })
	task, err := d.CreateTaskWithOptions("extract scope", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-extract-%d", stamp), CompanyIDs: []int64{companyID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "extract task", d.DeleteTask(task.ID)) })
	var extractedFID int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,'xss','Reflected XSS','reflected in search','high','confirmed')
		RETURNING id`, task.ID).Scan(&extractedFID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, extractedFID) })
	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("extracted=%d, want 1", n)
	}
	lessons, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(lessons) == 0 {
		t.Fatal("no lessons after extract")
	}
	var scoped *Lesson
	for i := range lessons {
		if lessons[i].CompanyID == companyID {
			scoped = &lessons[i]
			break
		}
	}
	if scoped == nil {
		t.Fatalf("extracted lesson was not scoped to company %d: %+v", companyID, lessons)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, scoped.ID) })
}

func TestExtractLessonsSkipsMultiCompanyTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	companyA, _, err := cs.UpsertCompany(fmt.Sprintf("LessonMultiA %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyA) })
	companyB, _, err := cs.UpsertCompany(fmt.Sprintf("LessonMultiB %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyB) })

	task, err := d.CreateTaskWithOptions("extract multi company", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-multi-%d", stamp), CompanyIDs: []int64{companyA, companyB},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "multi-company task", d.DeleteTask(task.ID)) })
	findingID := insertLessonFinding(t, d, task.ID, "confirmed")

	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("extracted=%d, want 0 for a multi-company task", n)
	}
	var evidence int
	if err := d.QueryRow(`
		SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE source_kind='finding' AND source_id=$1`, findingID).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if evidence != 0 {
		t.Fatalf("multi-company extract wrote %d evidence rows", evidence)
	}
}

func TestExtractLessonsGenericWhenTaskHasNoCompany(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTaskWithOptions("extract no company", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-nocompany-%d", stamp),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "no-company task", d.DeleteTask(task.ID)) })
	findingID := insertLessonFinding(t, d, task.ID, "confirmed")

	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("extracted=%d, want 1", n)
	}
	var lessonID, companyID int64
	if err := d.QueryRow(`
		SELECT l.id, COALESCE(l.company_id,0)
		FROM rsi_lessons l
		JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
		WHERE e.source_kind='finding' AND e.source_id=$1`, findingID).Scan(&lessonID, &companyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, lessonID) })
	if companyID != 0 {
		t.Fatalf("no-company extract scoped lesson to company %d", companyID)
	}
}

func TestTaskLessonsRanksCategoryBeforeGeneric(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	category, err := d.CreateTaskCategory(fmt.Sprintf("LessonCat %d", stamp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskCategory(category.ID)
		cleanupErr(t, "category", err)
	})
	task, err := d.CreateTaskWithOptions("lesson category rank", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-cat-%d", stamp), CategoryID: &category.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "category task", d.DeleteTask(task.ID)) })

	var catID, genericID int64
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id)
		VALUES ($1,'positive','xss','category prior',$2) RETURNING id`,
		fmt.Sprintf("lesson-cat-%d", stamp), category.ID).Scan(&catID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, catID) })
	// Generic last: without the category rank term, id DESC would put this first.
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive','xss','generic prior') RETURNING id`,
		fmt.Sprintf("lesson-cat-generic-%d", stamp)).Scan(&genericID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, genericID) })

	got, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("categorized task saw no lessons")
	}
	if got[0].ID != catID {
		t.Fatalf("category-scoped lesson should rank first, got id=%d category=%d (want %d)",
			got[0].ID, got[0].CategoryID, catID)
	}
	var sawCat, sawGeneric bool
	for _, l := range got {
		switch l.ID {
		case catID:
			sawCat = true
		case genericID:
			sawGeneric = true
		}
	}
	if !sawCat || !sawGeneric {
		t.Fatalf("want category and generic lessons, sawCat=%v sawGeneric=%v", sawCat, sawGeneric)
	}
}

func TestLogLessonUsageRecordsOnlyRendered(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTaskWithOptions("lesson usage", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-usage-%d", stamp),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "usage task", d.DeleteTask(task.ID)) })

	var firstID, secondID int64
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive','xss',$2) RETURNING id`,
		fmt.Sprintf("lesson-usage-a-%d", stamp),
		"Confirmed xss: "+strings.Repeat("a", 80)).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, firstID) })
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'negative','ssrf',$2) RETURNING id`,
		fmt.Sprintf("lesson-usage-b-%d", stamp),
		"Do not re-report: "+strings.Repeat("b", 80)).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, secondID) })

	lessons := []Lesson{
		{ID: firstID, Kind: "positive", Cue: "xss", Action: "Confirmed xss: " + strings.Repeat("a", 80), Support: 1},
		{ID: secondID, Kind: "negative", Cue: "ssrf", Action: "Do not re-report: " + strings.Repeat("b", 80), Support: 1},
	}
	_, ids := RenderLessons(lessons, 250)
	if len(ids) != 1 || ids[0] != firstID {
		t.Fatalf("rendered IDs=%v, want only %d", ids, firstID)
	}
	if err := d.LogLessonUsage(t.Context(), task.ID, ids, "shadow"); err != nil {
		t.Fatal(err)
	}

	rows, err := d.Query(`SELECT lesson_id FROM rsi_lesson_usage WHERE task_id=$1 ORDER BY lesson_id`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var logged []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		logged = append(logged, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(logged) != 1 || logged[0] != firstID {
		t.Fatalf("usage log=%v, want only rendered lesson %d (dropped %d)", logged, firstID, secondID)
	}
}

func insertLessonFinding(t *testing.T, d *DB, taskID int64, status string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,'xss','Reflected XSS','reflected in search','high',$2)
		RETURNING id`, taskID, status).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, id) })
	return id
}

func TestExtractLessonsRetractsReversedDisposition(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson retract %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-retract-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("first extract=%d, want 1", n)
	}
	first, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	var pos *Lesson
	for i := range first {
		if first[i].Kind == "positive" && strings.Contains(first[i].Action, label) {
			pos = &first[i]
			break
		}
	}
	if pos == nil {
		t.Fatalf("no positive lesson: %+v", first)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })
	posID := pos.ID

	if _, err := d.SetFindingStatus(fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}

	var posStatus string
	var posSupport int
	if err := d.QueryRow(`SELECT status,
		(SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
		FROM rsi_lessons WHERE id=$1`, posID).Scan(&posStatus, &posSupport); err != nil {
		t.Fatal(err)
	}
	if posStatus != "retired" || posSupport != 0 {
		t.Fatalf("positive after FP: status=%s support=%d", posStatus, posSupport)
	}
	var withdrawn int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE lesson_id=$1 AND withdrawn_at IS NOT NULL`, posID).Scan(&withdrawn); err != nil {
		t.Fatal(err)
	}
	if withdrawn != 1 {
		t.Fatalf("withdrawn evidence rows=%d, want the finding kept on the lesson", withdrawn)
	}

	afterFP, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	var neg *Lesson
	for i := range afterFP {
		if afterFP[i].ID == posID {
			t.Fatal("retired positive still selected")
		}
		if afterFP[i].Kind == "negative" && strings.Contains(afterFP[i].Action, label) {
			neg = &afterFP[i]
		}
	}
	if neg == nil {
		t.Fatalf("no negative lesson after FP: %+v", afterFP)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, neg.ID) })

	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}

	if err := d.QueryRow(`SELECT status,
		(SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
		FROM rsi_lessons WHERE id=$1`, posID).Scan(&posStatus, &posSupport); err != nil {
		t.Fatal(err)
	}
	if posStatus != "candidate" || posSupport != 1 {
		t.Fatalf("positive after re-confirm: status=%s support=%d", posStatus, posSupport)
	}

	var negStatus string
	var negSupport int
	if err := d.QueryRow(`SELECT status,
		(SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
		FROM rsi_lessons WHERE id=$1`, neg.ID).Scan(&negStatus, &negSupport); err != nil {
		t.Fatal(err)
	}
	if negStatus != "retired" || negSupport != 0 {
		t.Fatalf("negative after re-confirm: status=%s support=%d", negStatus, negSupport)
	}
}

func TestExtractLessonsRetireOnlyWhenLastEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson shared retract %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-shared-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var aID, bID int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&aID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, aID) })
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&bID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, bID) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	lessons, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	var pos *Lesson
	for i := range lessons {
		if lessons[i].Kind == "positive" && strings.Contains(lessons[i].Action, label) {
			pos = &lessons[i]
			break
		}
	}
	if pos == nil {
		t.Fatalf("no shared positive lesson: %+v", lessons)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })
	if pos.Support != 2 {
		t.Fatalf("shared support=%d, want 2", pos.Support)
	}

	if _, err := d.SetFindingStatus(aID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}

	var status string
	var support int
	if err := d.QueryRow(`SELECT status,
		(SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
		FROM rsi_lessons WHERE id=$1`, pos.ID).Scan(&status, &support); err != nil {
		t.Fatal(err)
	}
	if status == "retired" || support != 1 {
		t.Fatalf("shared positive should stay active with support 1, got status=%s support=%d", status, support)
	}

	after, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	var sawNeg bool
	for i := range after {
		if after[i].ID == pos.ID && after[i].Kind == "positive" {
			if after[i].Support != 1 {
				t.Fatalf("selected support=%d, want 1", after[i].Support)
			}
		}
		if after[i].Kind == "negative" && strings.Contains(after[i].Action, label) {
			sawNeg = true
			t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, after[i].ID) })
		}
	}
	if !sawNeg {
		t.Fatalf("expected a negative lesson for the flipped finding: %+v", after)
	}
}

func TestExtractLessonsRetractsAllRetests(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson all retests %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-all-retest-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	r1 := insertLessonRetest(t, d, fid, "reproduced")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	reproduced := findLessonByAction(t, d, task.ID, "positive", "Reproduced", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, reproduced.ID) })
	confirmed := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, confirmed.ID) })
	if positiveRetestEvidence(t, d, r1) != 1 {
		t.Fatal("first retest was not extracted")
	}

	r2 := insertLessonRetest(t, d, fid, "fixed")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	caution := findLessonByAction(t, d, task.ID, "caution", "Recheck", cue)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, caution.ID) })
	if positiveRetestEvidence(t, d, r1) != 1 {
		t.Fatal("older reproduced retest lost its evidence after a later fixed retest")
	}

	if _, err := d.SetFindingStatus(fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if n := positiveRetestEvidence(t, d, r1); n != 0 {
		t.Fatalf("older retest still has %d positive evidence rows after FP", n)
	}
	if n := positiveRetestEvidence(t, d, r2); n != 0 {
		t.Fatalf("latest retest still has %d positive evidence rows after FP", n)
	}
	status, support := lessonStatusSupport(t, d, reproduced.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("reproduced retest lesson after FP: status=%s support=%d", status, support)
	}
	status, support = lessonStatusSupport(t, d, confirmed.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("confirmed lesson after FP: status=%s support=%d", status, support)
	}
	neg := findLessonByAction(t, d, task.ID, "negative", "Do not re-report", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, neg.ID) })
}

func TestExtractLessonsDoesNotUnretireWithEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson keep retired %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-keep-retired-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	pos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })

	if _, err := d.Exec(`UPDATE rsi_lessons SET status='retired' WHERE id=$1`, pos.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	status, support := lessonStatusSupport(t, d, pos.ID)
	if status != "retired" {
		t.Fatalf("operator-retired lesson with evidence became %s", status)
	}
	if support != 1 {
		t.Fatalf("support=%d, want 1", support)
	}
}

func TestExtractLessonsLeavesAdopted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson keep adopted %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-keep-adopted-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	pos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })

	if _, err := d.Exec(`UPDATE rsi_lessons SET status='adopted' WHERE id=$1`, pos.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	status, _ := lessonStatusSupport(t, d, pos.ID)
	if status != "adopted" {
		t.Fatalf("adopted lesson became %s", status)
	}
}

func TestExtractLessonsReopenRetractsNothing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson reopen %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("xss-reopen-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	pos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })

	if _, err := d.SetFindingStatus(fid, FindingPending); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	status, support := lessonStatusSupport(t, d, pos.ID)
	if status != "candidate" || support != 1 {
		t.Fatalf("reopened finding retracted the lesson: status=%s support=%d", status, support)
	}
}

func TestDispositionChangeExtractsLessons(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson on patch %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-patch-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	pos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })

	if _, _, _, err := d.SetFindingStatusWithNotify(context.Background(), fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	status, support := lessonStatusSupport(t, d, pos.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("status change did not retract: status=%s support=%d", status, support)
	}
	neg := findLessonByAction(t, d, task.ID, "negative", "Do not re-report", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, neg.ID) })
	if !strings.Contains(neg.Action, "false_positive") {
		t.Fatalf("negative action=%q", neg.Action)
	}
}

func TestNegativeStatusReplacesPriorNegativeLesson(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson neg fork %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-neg-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','false_positive')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	first := findLessonByAction(t, d, task.ID, "negative", "false_positive", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, first.ID) })

	if _, err := d.SetFindingStatus(fid, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	status, support := lessonStatusSupport(t, d, first.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("prior negative lesson: status=%s support=%d", status, support)
	}
	second := findLessonByAction(t, d, task.ID, "negative", "duplicate", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, second.ID) })
	if second.ID == first.ID {
		t.Fatal("status change inside the negative group reused the old lesson")
	}
}

func TestMultiCompanyExtractStillRetracts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	companyA, _, err := cs.UpsertCompany(fmt.Sprintf("LessonRetractA %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyA) })
	companyB, _, err := cs.UpsertCompany(fmt.Sprintf("LessonRetractB %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyB) })
	task, err := d.CreateTaskWithOptions("extract then multi", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-retract-multi-%d", stamp), CompanyIDs: []int64{companyA},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-multi-retract-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	pos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, pos.ID) })

	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1,'company',$2,'manual',true)`, task.ID, companyB); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("multi-company extract wrote %d lessons", n)
	}
	status, support := lessonStatusSupport(t, d, pos.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("lesson after the task gained a second company: status=%s support=%d", status, support)
	}
}

// A second company stops new writes, but the disposition did not change: the
// negative lesson written while the task had one company keeps its evidence.
func TestMultiCompanyExtractKeepsUnchangedNegative(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	companyA, _, err := cs.UpsertCompany(fmt.Sprintf("LessonKeepNegA %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyA) })
	companyB, _, err := cs.UpsertCompany(fmt.Sprintf("LessonKeepNegB %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyB) })
	task, err := d.CreateTaskWithOptions("negative then multi", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("lesson-keep-neg-%d", stamp), CompanyIDs: []int64{companyA},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-keep-neg-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','false_positive')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	neg := findLessonByAction(t, d, task.ID, "negative", "false_positive", label)
	if _, err := d.Exec(`UPDATE rsi_lessons SET status='adopted' WHERE id=$1`, neg.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1,'company',$2,'manual',true)`, task.ID, companyB); err != nil {
		t.Fatal(err)
	}
	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("multi-company extract wrote %d lessons", n)
	}
	status, support := lessonStatusSupport(t, d, neg.ID)
	if status != "adopted" || support != 1 {
		t.Fatalf("unchanged negative after a second company: status=%s support=%d, want adopted 1", status, support)
	}

	// A status change inside the negative group still withdraws it.
	if _, err := d.SetFindingStatus(fid, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	status, support = lessonStatusSupport(t, d, neg.ID)
	if status != "retired" || support != 0 {
		t.Fatalf("negative after false_positive -> duplicate: status=%s support=%d, want retired 0", status, support)
	}
}

// liveNegativeLesson returns the one negative lesson that holds this finding as
// live evidence.
func liveNegativeLesson(t *testing.T, d *DB, findingID int64) (id int64, key, action string) {
	t.Helper()
	if err := d.QueryRow(`
		SELECT l.id, l.dedupe_key, l.action FROM rsi_lessons l
		JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
		WHERE l.kind='negative' AND e.source_kind='finding' AND e.source_id=$1
		  AND e.withdrawn_at IS NULL`, findingID).Scan(&id, &key, &action); err != nil {
		t.Fatalf("live negative lesson of finding %d: %v", findingID, err)
	}
	return id, key, action
}

// A summary long enough to fill the action cap must not cut the status off:
// false_positive and duplicate would then share one action and one key.
func TestNegativeStatusSurvivesActionCap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson long summary %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-long-%d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	summary := fmt.Sprintf("long-%d-", stamp)
	summary += strings.Repeat("x", 300-utf8.RuneCountInString(summary))
	if n := utf8.RuneCountInString(summary); n != 300 {
		t.Fatalf("summary has %d runes, want 300", n)
	}
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','false_positive')
		RETURNING id`, task.ID, cue, summary).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	firstID, firstKey, firstAction := liveNegativeLesson(t, d, fid)

	if _, err := d.SetFindingStatus(fid, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	n, err := d.ExtractLessonsForTask(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("duplicate extract wrote %d lessons, want 1", n)
	}
	secondID, secondKey, secondAction := liveNegativeLesson(t, d, fid)
	if secondID == firstID || secondKey == firstKey {
		t.Fatalf("false_positive and duplicate share lesson %d / key %s", secondID, secondKey)
	}
	if !strings.HasSuffix(firstAction, "(prior false_positive)") {
		t.Fatalf("false_positive action lost its status: %q", firstAction)
	}
	if !strings.HasSuffix(secondAction, "(prior duplicate)") {
		t.Fatalf("duplicate action lost its status: %q", secondAction)
	}
	if n := utf8.RuneCountInString(secondAction); n > lessonActionMax {
		t.Fatalf("action has %d runes, cap is %d", n, lessonActionMax)
	}
	status, support := lessonStatusSupport(t, d, firstID)
	if status != "retired" || support != 0 {
		t.Fatalf("false_positive lesson after duplicate: status=%s support=%d, want retired 0", status, support)
	}
}

// A pending or in-progress finding has no outcome yet, so even a completed
// retest on it writes no caution.
func TestCautionNeedsFindingOutcome(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson caution open %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-caution-open-%d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })

	for _, status := range []string{FindingPending, FindingInProgress} {
		var fid int64
		if err := d.QueryRow(`
			INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
			VALUES ($1,$2,'Reflected XSS','reflected in search','high',$3)
			RETURNING id`, task.ID, cue, status).Scan(&fid); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
		for _, verdict := range []string{"fixed", "inconclusive"} {
			rid := insertLessonRetestStatus(t, d, fid, "completed", verdict)
			if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
				t.Fatal(err)
			}
			if n := retestEvidence(t, d, rid); n != 0 {
				t.Fatalf("finding status=%s, completed %s retest wrote %d evidence rows", status, verdict, n)
			}
		}
	}
	var lessons int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lessons WHERE cue=$1`, cue).Scan(&lessons); err != nil {
		t.Fatal(err)
	}
	if lessons != 0 {
		t.Fatalf("open findings produced %d lessons", lessons)
	}
}

// A reversed disposition withdraws the finding's evidence, and a caution from
// its retest is part of that evidence. Confirming again restores it.
func TestFalsePositiveWithdrawsRetestCaution(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson caution fp %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-caution-fp-%d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS','reflected in search','high','confirmed')
		RETURNING id`, task.ID, cue).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })
	insertLessonRetestStatus(t, d, fid, "completed", "inconclusive")

	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	caution := findLessonByAction(t, d, task.ID, "caution", "Recheck", cue)
	if status, support := lessonStatusSupport(t, d, caution.ID); status != "candidate" || support != 1 {
		t.Fatalf("caution after confirmed: status=%s support=%d, want candidate 1", status, support)
	}

	if _, err := d.SetFindingStatus(fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if status, support := lessonStatusSupport(t, d, caution.ID); status != "retired" || support != 0 {
		t.Fatalf("caution after false_positive: status=%s support=%d, want retired 0", status, support)
	}

	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if status, support := lessonStatusSupport(t, d, caution.ID); status != "candidate" || support != 1 {
		t.Fatalf("caution after re-confirm: status=%s support=%d, want candidate 1", status, support)
	}
}

func insertLessonRetest(t *testing.T, d *DB, findingID int64, verdict string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`
		INSERT INTO finding_retests(finding_id,status,verdict,snapshot)
		VALUES ($1,'completed',$2,'{}'::jsonb)
		RETURNING id`, findingID, verdict).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM finding_retests WHERE id=$1`, id) })
	return id
}

func insertLessonRetestStatus(t *testing.T, d *DB, findingID int64, status, verdict string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`
		INSERT INTO finding_retests(finding_id,status,verdict,snapshot)
		VALUES ($1,$2,$3,'{}'::jsonb)
		RETURNING id`, findingID, status, verdict).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM finding_retests WHERE id=$1`, id) })
	return id
}

// retestEvidence counts every evidence row of this retest, live or withdrawn,
// in lessons of any kind.
func retestEvidence(t *testing.T, d *DB, retestID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`
		SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE source_kind='retest' AND source_id=$1`, retestID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A staged verdict on a retest that did not complete is not an outcome:
// FinishFindingRetest turns completed-without-verdict into failed, and a
// stopped or failed retest keeps whatever verdict the agent staged.
func TestExtractLessonsIgnoresUnfinishedRetests(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson unfinished retest %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	cue := fmt.Sprintf("xss-unfinished-%d", stamp)
	label := fmt.Sprintf("reflected in search %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Reflected XSS',$3,'high','confirmed')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	for _, status := range []string{"pending", "running", "failed", "stopped"} {
		for _, verdict := range []string{"reproduced", "fixed", "inconclusive"} {
			rid := insertLessonRetestStatus(t, d, fid, status, verdict)
			if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
				t.Fatal(err)
			}
			if n := retestEvidence(t, d, rid); n != 0 {
				t.Fatalf("retest status=%s verdict=%s wrote %d evidence rows", status, verdict, n)
			}
			if status == "pending" || status == "running" {
				// idx_finding_retests_active allows one active retest per finding.
				cleanupExec(t, d, `DELETE FROM finding_retests WHERE id=$1`, rid)
			}
		}
	}
	var retestLessons int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lessons
		WHERE cue=$1 AND (kind='caution' OR action LIKE 'Reproduced %')`, cue).Scan(&retestLessons); err != nil {
		t.Fatal(err)
	}
	if retestLessons != 0 {
		t.Fatalf("unfinished retests produced %d lessons", retestLessons)
	}

	done := insertLessonRetestStatus(t, d, fid, "completed", "reproduced")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if n := positiveRetestEvidence(t, d, done); n != 1 {
		t.Fatalf("completed reproduced retest: positive evidence=%d, want 1", n)
	}
	findLessonByAction(t, d, task.ID, "positive", "Reproduced", label)

	// A later unfinished retest does not hide the completed one.
	insertLessonRetestStatus(t, d, fid, "running", "fixed")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if n := positiveRetestEvidence(t, d, done); n != 1 {
		t.Fatalf("completed retest after a running one: positive evidence=%d, want 1", n)
	}

	inconclusive := insertLessonRetestStatus(t, d, fid, "completed", "inconclusive")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if n := retestEvidence(t, d, inconclusive); n != 1 {
		t.Fatalf("completed inconclusive retest: evidence=%d, want 1", n)
	}
	findLessonByAction(t, d, task.ID, "caution", "Recheck", cue)
}

func findLessonByAction(t *testing.T, d *DB, taskID int64, kind, actionPrefix, label string) *Lesson {
	t.Helper()
	lessons, err := d.TaskLessons(t.Context(), taskID, 8)
	if err != nil {
		t.Fatal(err)
	}
	for i := range lessons {
		if lessons[i].Kind == kind && strings.Contains(lessons[i].Action, actionPrefix) && strings.Contains(lessons[i].Action, label) {
			return &lessons[i]
		}
	}
	t.Fatalf("no %s lesson with %q and %q: %+v", kind, actionPrefix, label, lessons)
	return nil
}

func positiveRetestEvidence(t *testing.T, d *DB, retestID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`
		SELECT COUNT(*) FROM rsi_lesson_evidence e
		JOIN rsi_lessons l ON l.id=e.lesson_id
		WHERE e.source_kind='retest' AND e.source_id=$1 AND l.kind='positive'
		  AND e.withdrawn_at IS NULL`, retestID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func lessonStatusSupport(t *testing.T, d *DB, lessonID int64) (status string, support int) {
	t.Helper()
	if err := d.QueryRow(`SELECT status,
		(SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
		FROM rsi_lessons WHERE id=$1`, lessonID).Scan(&status, &support); err != nil {
		t.Fatal(err)
	}
	return status, support
}

// Re-confirming a previously withdrawn finding must NOT clear withdrawn_at on
// the old evidence row: the withdrawal row stays for history and re-confirmation
// inserts a new live row (#269).
func TestReconfirmingFindingPreservesWithdrawalHistory(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("withdraw-history", "test withdrawal history", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	rec, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "ssrf",
		Name:          "SSRF on webhook",
		Severity:      "high",
		Summary:       "SSRF on webhook endpoint",
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, fid)
	})

	// 1. Confirm -> positive lesson created with 1 live evidence row.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	var lessonID, firstRowID int64
	if err := d.QueryRow(`SELECT e.lesson_id, e.id
		FROM rsi_lesson_evidence e JOIN rsi_lessons l ON l.id=e.lesson_id
		WHERE l.kind='positive' AND e.source_kind='finding' AND e.source_id=$1 AND e.withdrawn_at IS NULL`,
		fid).Scan(&lessonID, &firstRowID); err != nil {
		t.Fatalf("positive evidence row: %v", err)
	}

	// 2. Flip to false_positive -> firstRowID gets withdrawn_at set.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	var withdrawnAt1 sql.NullTime
	if err := d.QueryRow(`SELECT withdrawn_at FROM rsi_lesson_evidence WHERE id=$1`, firstRowID).Scan(&withdrawnAt1); err != nil {
		t.Fatal(err)
	}
	if !withdrawnAt1.Valid {
		t.Fatalf("expected firstRowID=%d to have withdrawn_at set after false_positive", firstRowID)
	}

	// 3. Re-confirm -> old withdrawal row stays untouched, new live row is inserted.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	var withdrawnAt2 sql.NullTime
	if err := d.QueryRow(`SELECT withdrawn_at FROM rsi_lesson_evidence WHERE id=$1`, firstRowID).Scan(&withdrawnAt2); err != nil {
		t.Fatal(err)
	}
	if !withdrawnAt2.Valid || !withdrawnAt2.Time.Equal(withdrawnAt1.Time) {
		t.Fatalf("old withdrawal row %d was altered: got %v, want %v", firstRowID, withdrawnAt2, withdrawnAt1)
	}

	var secondRowID int64
	if err := d.QueryRow(`SELECT id FROM rsi_lesson_evidence
		WHERE lesson_id=$1 AND source_kind='finding' AND source_id=$2 AND withdrawn_at IS NULL`,
		lessonID, fid).Scan(&secondRowID); err != nil {
		t.Fatalf("new live evidence row missing after re-confirm: %v", err)
	}
	if secondRowID == firstRowID {
		t.Fatalf("re-confirm reused old row %d instead of inserting a new live row", firstRowID)
	}

	// 4. Repeat extraction is idempotent: still 1 live + 1 withdrawn row.
	if _, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	var totalRows, liveRows, withdrawnRows int
	if err := d.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE withdrawn_at IS NULL), COUNT(*) FILTER (WHERE withdrawn_at IS NOT NULL)
		FROM rsi_lesson_evidence WHERE lesson_id=$1 AND source_kind='finding' AND source_id=$2`,
		lessonID, fid).Scan(&totalRows, &liveRows, &withdrawnRows); err != nil {
		t.Fatal(err)
	}
	if totalRows != 2 || liveRows != 1 || withdrawnRows != 1 {
		t.Fatalf("evidence rows = total %d live %d withdrawn %d, want 2 / 1 / 1", totalRows, liveRows, withdrawnRows)
	}
	if status, support := lessonStatusSupport(t, d, lessonID); status != "candidate" || support != 1 {
		t.Fatalf("lesson status=%s support=%d, want candidate / 1", status, support)
	}
}

// Lesson extraction now runs inside the same transaction as status changes and
// retest completion (#269). If extraction fails, the status / retest write
// rolls back atomically so the DB never ends up with a flipped finding status
// and a stale selectable lesson.
func TestLessonExtractionFailureRollsBackStatusAndRetest(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("lesson-tx-rollback", "test lesson extraction tx rollback", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	rec, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "sqli",
		Name:          "SQLi in filter",
		Severity:      "high",
		Summary:       "Boolean SQLi in filter param",
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, fid)
	})

	// Seed a confirmed finding and its positive lesson.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	var posLessonID int64
	if err := d.QueryRow(`SELECT e.lesson_id
		FROM rsi_lesson_evidence e JOIN rsi_lessons l ON l.id=e.lesson_id
		WHERE l.kind='positive' AND e.source_kind='finding' AND e.source_id=$1 AND e.withdrawn_at IS NULL`,
		fid).Scan(&posLessonID); err != nil {
		t.Fatalf("positive lesson missing: %v", err)
	}

	injected := errors.New("injected lesson extraction failure")
	prevHook := lessonSyncTxTestHook
	t.Cleanup(func() { lessonSyncTxTestHook = prevHook })

	// 1. Single status path: failure during lesson extraction rolls back status.
	lessonSyncTxTestHook = func(ctx context.Context, tx *sql.Tx, taskID int64) error { return injected }
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingFalsePositive); !errors.Is(err, injected) {
		t.Fatalf("single status err=%v, want %v", err, injected)
	}
	f, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != FindingConfirmed {
		t.Fatalf("single status leaked %q after rollback, want %q", f.Status, FindingConfirmed)
	}
	if status, support := lessonStatusSupport(t, d, posLessonID); status != "candidate" || support != 1 {
		t.Fatalf("positive lesson after single rollback: status=%s support=%d, want candidate / 1", status, support)
	}

	// 2. Bulk status path: failure during lesson extraction rolls back status.
	if _, err := d.SetFindingStatusesWithNotify(ctx, []int64{fid}, FindingFalsePositive); !errors.Is(err, injected) {
		t.Fatalf("bulk status err=%v, want %v", err, injected)
	}
	f, err = d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != FindingConfirmed {
		t.Fatalf("bulk status leaked %q after rollback, want %q", f.Status, FindingConfirmed)
	}

	// 3. Retest path: failure during lesson extraction rolls back both retest
	// completion and the finding status transition.
	lessonSyncTxTestHook = nil
	retest, conv, _, err := d.CreateFindingRetest(ctx, fid, "verify fix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(conv.ID) })
	if _, err := d.StartFindingRetest(ctx, retest.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, conv.ID, "fixed", "patched", "verified 400 on payload", "benign control request returned 200"); err != nil {
		t.Fatal(err)
	}

	lessonSyncTxTestHook = func(ctx context.Context, tx *sql.Tx, taskID int64) error { return injected }
	if err := d.FinishFindingRetest(retest.ID, "completed", ""); !errors.Is(err, injected) {
		t.Fatalf("FinishFindingRetest err=%v, want %v", err, injected)
	}
	f, err = d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != FindingConfirmed {
		t.Fatalf("retest status leaked %q after rollback, want %q", f.Status, FindingConfirmed)
	}
	var retestStatus string
	if err := d.QueryRow(`SELECT status FROM finding_retests WHERE id=$1`, retest.ID).Scan(&retestStatus); err != nil {
		t.Fatal(err)
	}
	if retestStatus == "completed" {
		t.Fatalf("retest status committed %q despite lesson extraction rollback", retestStatus)
	}

	// 4. Once extraction succeeds, the status flip and lesson retirement commit together.
	lessonSyncTxTestHook = nil
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	f, err = d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != FindingFalsePositive {
		t.Fatalf("status=%q after retry, want %q", f.Status, FindingFalsePositive)
	}
	if status, support := lessonStatusSupport(t, d, posLessonID); status != "retired" || support != 0 {
		t.Fatalf("positive lesson after FP commit: status=%s support=%d, want retired / 0", status, support)
	}
}

func TestSelectTaskLessonsNoPositiveStarvation(t *testing.T) {
	t.Run("high_support_negative_beats_eight_low_support_positives", func(t *testing.T) {
		candidates := make([]Lesson, 0, 9)
		for i := int64(1); i <= 8; i++ {
			candidates = append(candidates, Lesson{
				ID:      i,
				Kind:    "positive",
				Cue:     fmt.Sprintf("cue-pos-%d", i),
				Action:  fmt.Sprintf("Confirmed issue %d", i),
				Status:  "candidate",
				Support: 1,
			})
		}
		candidates = append(candidates, Lesson{
			ID:      9,
			Kind:    "negative",
			Cue:     "cue-neg-fp",
			Action:  "Do not re-report without new mechanics: scanner noise (prior false_positive)",
			Status:  "candidate",
			Support: 100,
		})

		got := selectTaskLessons(candidates, taskLessonContext{}, 8)
		if len(got) != 8 {
			t.Fatalf("len=%d, want 8", len(got))
		}
		if got[0].ID != 9 || got[0].Kind != "negative" || got[0].Support != 100 {
			t.Fatalf("expected support=100 negative lesson first, got %+v", got[0])
		}
	})

	t.Run("balanced_kind_representation_caps_positives_and_reserves_kinds", func(t *testing.T) {
		var candidates []Lesson
		for i := int64(1); i <= 8; i++ {
			candidates = append(candidates, Lesson{
				ID: i, Kind: "positive", Cue: "alpha", Action: "Confirmed alpha", Status: "candidate", Support: 10,
			})
		}
		for i := int64(9); i <= 12; i++ {
			candidates = append(candidates, Lesson{
				ID: i, Kind: "negative", Cue: "beta", Action: "Do not re-report beta", Status: "candidate", Support: 2,
			})
		}
		for i := int64(13); i <= 14; i++ {
			candidates = append(candidates, Lesson{
				ID: i, Kind: "caution", Cue: "gamma", Action: "Recheck gamma", Status: "candidate", Support: 1,
			})
		}

		got := selectTaskLessons(candidates, taskLessonContext{}, 8)
		if len(got) != 8 {
			t.Fatalf("len=%d, want 8", len(got))
		}
		counts := map[string]int{}
		for _, l := range got {
			counts[l.Kind]++
		}
		if counts["positive"] != 4 {
			t.Fatalf("positive count=%d, want ceil(8/2)=4 (counts=%v)", counts["positive"], counts)
		}
		if counts["negative"] < 1 || counts["caution"] < 1 {
			t.Fatalf("expected negative and caution representation, counts=%v", counts)
		}
		if counts["negative"] != 3 || counts["caution"] != 1 {
			t.Fatalf("expected 3 negatives and 1 caution by rank, counts=%v", counts)
		}
	})

	t.Run("negative_flood_does_not_starve_positive_or_caution", func(t *testing.T) {
		var candidates []Lesson
		for i := int64(1); i <= 10; i++ {
			candidates = append(candidates, Lesson{
				ID: i, Kind: "negative", Cue: "fp", Action: "Do not re-report", Status: "candidate", Support: 20,
			})
		}
		candidates = append(candidates,
			Lesson{ID: 11, Kind: "positive", Cue: "hit", Action: "Confirmed hit", Status: "candidate", Support: 1},
			Lesson{ID: 12, Kind: "caution", Cue: "warn", Action: "Recheck warn", Status: "candidate", Support: 1},
		)

		got := selectTaskLessons(candidates, taskLessonContext{}, 8)
		if len(got) != 8 {
			t.Fatalf("len=%d, want 8", len(got))
		}
		counts := map[string]int{}
		for _, l := range got {
			counts[l.Kind]++
		}
		if counts["positive"] != 1 || counts["caution"] != 1 || counts["negative"] != 6 {
			t.Fatalf("unexpected balanced counts=%v", counts)
		}
	})

	t.Run("backfills_to_limit_when_single_kind", func(t *testing.T) {
		var candidates []Lesson
		for i := int64(1); i <= 10; i++ {
			candidates = append(candidates, Lesson{
				ID: i, Kind: "positive", Cue: "only", Action: "Confirmed only", Status: "candidate", Support: int(i),
			})
		}
		got := selectTaskLessons(candidates, taskLessonContext{}, 8)
		if len(got) != 8 {
			t.Fatalf("len=%d, want 8", len(got))
		}
		if got[0].Support != 10 || got[7].Support != 3 {
			t.Fatalf("expected top 8 by support DESC, got first=%d last=%d", got[0].Support, got[7].Support)
		}
	})

	t.Run("limit_below_three_uses_strict_rank", func(t *testing.T) {
		candidates := []Lesson{
			{ID: 1, Kind: "positive", Cue: "a", Status: "candidate", Support: 10},
			{ID: 2, Kind: "positive", Cue: "b", Status: "candidate", Support: 9},
			{ID: 3, Kind: "negative", Cue: "c", Status: "candidate", Support: 1},
		}
		got := selectTaskLessons(candidates, taskLessonContext{}, 2)
		if len(got) != 2 || got[0].ID != 1 || got[1].ID != 2 {
			t.Fatalf("limit=2 got %+v, want IDs 1,2", got)
		}
	})
}

func TestLessonCueScoreAndSynonymMatching(t *testing.T) {
	synonymCases := []struct {
		name    string
		cue     string
		ctxText string
	}{
		{"sqli_to_sql_injection", "sqli", "Audit login endpoint for SQL Injection"},
		{"sql_injection_to_sqli", "SQL Injection", "Check sqli in filter parameter"},
		{"xss_to_cross_site_scripting", "xss", "Test search bar for cross-site scripting"},
		{"ssrf_to_full_name", "ssrf", "Webhook fetcher server-side request forgery"},
		{"idor_to_bola", "idor", "Check invoice API for BOLA issues"},
		{"bola_to_broken_object_level", "bola", "Test broken object level authorization on /orders"},
		{"rce_to_command_injection", "rce", "Inspect ping diagnostic for OS command injection"},
		{"lfi_to_path_traversal", "lfi", "Download handler path traversal check"},
		{"ssti_to_template_injection", "ssti", "Render preview server-side template injection"},
		{"xxe_to_xml_external_entity", "xxe", "SOAP parser XML External Entity"},
		{"csrf_to_xsrf", "csrf", "Account settings missing XSRF protection"},
		{"jwt_to_json_web_token", "jwt", "Inspect JSON Web Token verification"},
		{"oauth_to_oidc", "oauth", "Review OIDC callback redirect validation"},
		{"graphql_asset", "graphql", "https://app.test/api/graphql GraphQL NodeJS"},
		{"upload_multipart", "upload", "Avatar handler multipart file upload"},
		{"auth_access_control", "auth", "Audit broken access control across tenant roles"},
	}
	for _, tc := range synonymCases {
		t.Run(tc.name, func(t *testing.T) {
			ctxNorm := normalizeLessonSearchText(tc.ctxText)
			ctxTokens := lessonTokensFromNormalized(ctxNorm)
			matched := lessonCueScore(Lesson{Cue: tc.cue}, ctxTokens, ctxNorm)
			unrelated := lessonCueScore(Lesson{Cue: "unrelated_class_xyz"}, ctxTokens, ctxNorm)
			if matched < 90 {
				t.Fatalf("cue=%q ctx=%q score=%d, want >= 90", tc.cue, tc.ctxText, matched)
			}
			if unrelated != 0 {
				t.Fatalf("unrelated cue scored %d, want 0", unrelated)
			}
		})
	}

	t.Run("word_boundary_prevents_substring_false_positives", func(t *testing.T) {
		boundaryCases := []struct {
			cue     string
			ctxText string
		}{
			{"rce", "Check resource and commerce endpoints"},
			{"lfi", "Upload a selfie profile photo"},
			{"auth", "List blog author biographies"},
			{"sql", "Inspect mysqlitewrapper docs"},
		}
		for _, tc := range boundaryCases {
			ctxNorm := normalizeLessonSearchText(tc.ctxText)
			ctxTokens := lessonTokensFromNormalized(ctxNorm)
			if got := lessonCueScore(Lesson{Cue: tc.cue}, ctxTokens, ctxNorm); got != 0 {
				t.Fatalf("substring false match: cue=%q ctx=%q scored %d, want 0", tc.cue, tc.ctxText, got)
			}
		}
	})

	t.Run("action_overlap_breaks_ties_below_cue_weight", func(t *testing.T) {
		ctxNorm := normalizeLessonSearchText("Audit SQL Injection on /api/orders checkout")
		ctxTokens := lessonTokensFromNormalized(ctxNorm)

		sqliOrders := Lesson{Cue: "sqli", Action: "Confirmed sqli: union injection in /api/orders sort param"}
		sqliUsers := Lesson{Cue: "sqli", Action: "Confirmed sqli: boolean blind in /api/users"}
		unrelatedOrders := Lesson{Cue: "xxe", Action: "Confirmed xxe: checkout orders xml"}

		sOrders := lessonCueScore(sqliOrders, ctxTokens, ctxNorm)
		sUsers := lessonCueScore(sqliUsers, ctxTokens, ctxNorm)
		sUnrelated := lessonCueScore(unrelatedOrders, ctxTokens, ctxNorm)

		if sOrders <= sUsers {
			t.Fatalf("expected action overlap tiebreaker to prefer orders (%d) over users (%d)", sOrders, sUsers)
		}
		if sUsers <= sUnrelated {
			t.Fatalf("canonical cue match (%d) must outweigh action-only overlap (%d)", sUsers, sUnrelated)
		}
	})

	t.Run("empty_context_scores_zero", func(t *testing.T) {
		if got := lessonCueScore(Lesson{Cue: "sqli", Action: "Confirmed sqli: union"}, nil, ""); got != 0 {
			t.Fatalf("empty context score=%d, want 0", got)
		}
	})
}

func TestSelectTaskLessonsCueRankingAndScopeIsolation(t *testing.T) {
	t.Run("cue_matching_ranks_relevant_lessons_above_unrelated_same_scope", func(t *testing.T) {
		taskCtx := taskLessonContext{
			Goal:        "Test SQL Injection and BOLA on GraphQL upload API",
			Description: "Focus on invoice mutation endpoints",
			AssetHints:  []string{"https://app.example/api/graphql", "https://app.example/upload/avatar"},
		}
		candidates := []Lesson{
			{ID: 100, Kind: "positive", Cue: "xss", Action: "Confirmed xss: reflected in search", Status: "candidate", Support: 20},
			{ID: 99, Kind: "positive", Cue: "ssrf", Action: "Confirmed ssrf: webhook metadata", Status: "candidate", Support: 15},
			{ID: 10, Kind: "positive", Cue: "sqli", Action: "Confirmed sqli: union in invoice query", Status: "candidate", Support: 1},
			{ID: 11, Kind: "negative", Cue: "idor", Action: "Do not re-report without new mechanics: invoice check (prior false_positive)", Status: "candidate", Support: 1},
			{ID: 12, Kind: "positive", Cue: "graphql", Action: "Confirmed graphql: batching auth bypass", Status: "candidate", Support: 1},
			{ID: 13, Kind: "caution", Cue: "upload", Action: "Recheck before reporting upload: a prior retest was inconclusive", Status: "candidate", Support: 1},
		}

		got := selectTaskLessons(candidates, taskCtx, 8)
		if len(got) != 6 {
			t.Fatalf("len=%d, want 6", len(got))
		}
		for i := range 4 {
			if got[i].CueScore <= 0 {
				t.Fatalf("top 4 lesson %d (%s) should have positive CueScore, got %+v", i, got[i].Cue, got[i])
			}
		}
		if got[4].CueScore != 0 || got[5].CueScore != 0 {
			t.Fatalf("unrelated lessons should trail matched lessons: %+v", got[4:])
		}
	})

	t.Run("scope_tier_precedes_cue_and_strictly_isolates_companies", func(t *testing.T) {
		candidates := []Lesson{
			{ID: 1, Kind: "positive", Cue: "xss", CompanyID: 10, CategoryID: 5, Status: "candidate", Support: 1},
			{ID: 2, Kind: "positive", Cue: "sqli", CompanyID: 10, CategoryID: 0, Status: "candidate", Support: 50},
			{ID: 3, Kind: "positive", Cue: "sqli", CompanyID: 20, CategoryID: 5, Status: "candidate", Support: 99},
			{ID: 4, Kind: "positive", Cue: "sqli", CompanyID: 0, CategoryID: 5, Status: "candidate", Support: 99},
			{ID: 5, Kind: "positive", Cue: "sqli", CompanyID: 10, CategoryID: 99, Status: "candidate", Support: 99},
			{ID: 6, Kind: "positive", Cue: "sqli", CompanyID: 10, CategoryID: 5, Status: "retired", Support: 99},
		}

		// Company 10 + Category 5 task: sees only company 10 + (category 5 or 0), never company 20, never generic, never wrong category, never retired.
		gotCo := selectTaskLessons(candidates, taskLessonContext{
			CompanyIDs: []int64{10},
			CategoryID: 5,
			Goal:       "Find SQL Injection",
		}, 8)
		if len(gotCo) != 2 {
			t.Fatalf("company task got %d lessons (%+v), want 2", len(gotCo), gotCo)
		}
		if gotCo[0].ID != 1 || gotCo[1].ID != 2 {
			t.Fatalf("category match must rank ahead of generic company lesson: got IDs %d,%d want 1,2", gotCo[0].ID, gotCo[1].ID)
		}

		// Unscoped task: sees only generic (CompanyID == 0), never any company-scoped lesson.
		gotUnscoped := selectTaskLessons(candidates, taskLessonContext{
			CategoryID: 5,
			Goal:       "Find SQL Injection",
		}, 8)
		if len(gotUnscoped) != 1 || gotUnscoped[0].ID != 4 {
			t.Fatalf("unscoped task leaked company lessons or missed generic: %+v", gotUnscoped)
		}
	})
}

func TestPlanFindingLessonsUnattendedAndRetraction(t *testing.T) {
	t.Run("unverified_pending_produces_nothing_by_default", func(t *testing.T) {
		plan := planFindingLessons(findingLessonRow{
			findingID: 10, vulnclass: "sqli", summary: "union in search", severity: "high",
			status: FindingPending, verificationStatus: VerificationUnverified, poeLevel: 0,
			retestID: 50, verdict: "inconclusive",
		}, LessonExtractOptions{IncludeUnattendedRetests: false}, false)
		if len(plan.add) != 0 {
			t.Fatalf("expected 0 additions for unverified pending finding, got %+v", plan.add)
		}
		if plan.retractFindingPos || plan.retractFindingNeg || plan.retractRetestPos || plan.retractRetestCaution {
			t.Fatalf("unverified pending must not retract human or retest evidence: %+v", plan)
		}
		if !plan.retractVerifiedPos || !plan.retractVerifiedNeg {
			t.Fatalf("unverified pending should retract stale machine-verified evidence: %+v", plan)
		}
	})

	t.Run("pending_poe_below_3_not_extracted", func(t *testing.T) {
		plan := planFindingLessons(findingLessonRow{
			findingID: 11, vulnclass: "sqli", summary: "error message only", severity: "medium",
			status: FindingPending, verificationStatus: VerificationVerified, poeLevel: 2,
		}, LessonExtractOptions{}, false)
		if len(plan.add) != 0 {
			t.Fatalf("POE L2 must not extract verified lesson, got %+v", plan.add)
		}
	})

	t.Run("pending_s1_verified_poe3_extracts_positive_and_retest", func(t *testing.T) {
		plan := planFindingLessons(findingLessonRow{
			findingID: 12, vulnclass: "sqli", summary: "extracted admin hash", severity: "critical",
			status: FindingPending, verificationStatus: VerificationVerified, poeLevel: 3,
			retestID: 61, verdict: "reproduced",
		}, LessonExtractOptions{}, false)
		if len(plan.add) != 2 {
			t.Fatalf("expected 2 additions (finding_verified + retest), got %+v", plan.add)
		}
		if plan.add[0].kind != "positive" || plan.add[0].sourceKind != "finding_verified" || !strings.HasPrefix(plan.add[0].action, "Verified sqli:") {
			t.Fatalf("unexpected verified candidate: %+v", plan.add[0])
		}
		if plan.add[1].kind != "positive" || plan.add[1].sourceKind != "retest" || plan.add[1].sourceID != 61 {
			t.Fatalf("unexpected retest candidate: %+v", plan.add[1])
		}
		if !plan.retractVerifiedNeg {
			t.Fatal("verified positive should retract prior verified negative")
		}
	})

	t.Run("reopened_with_live_human_evidence_skips_duplicate_verified", func(t *testing.T) {
		plan := planFindingLessons(findingLessonRow{
			findingID: 13, vulnclass: "xss", summary: "reflected", severity: "high",
			status: FindingPending, verificationStatus: VerificationVerified, poeLevel: 3,
		}, LessonExtractOptions{}, true)
		if len(plan.add) != 0 {
			t.Fatalf("expected no duplicate finding_verified when live human evidence exists, got %+v", plan.add)
		}
	})

	t.Run("pending_s1_false_positive_extracts_negative_and_preserves_suffix", func(t *testing.T) {
		longSummary := strings.Repeat("z", 350)
		plan := planFindingLessons(findingLessonRow{
			findingID: 14, vulnclass: "ssrf", summary: longSummary, severity: "high",
			status: FindingPending, verificationStatus: VerificationFalsePositive, poeLevel: 0,
		}, LessonExtractOptions{}, false)
		if len(plan.add) != 1 {
			t.Fatalf("expected 1 negative candidate, got %+v", plan.add)
		}
		cand := plan.add[0]
		if cand.kind != "negative" || cand.sourceKind != "finding_verified" {
			t.Fatalf("unexpected candidate: %+v", cand)
		}
		if !strings.HasSuffix(cand.action, "(prior verified_false_positive)") {
			t.Fatalf("suffix truncated: %q", cand.action)
		}
		if n := utf8.RuneCountInString(cand.action); n > lessonActionMax {
			t.Fatalf("action length %d > %d", n, lessonActionMax)
		}
		if !plan.retractVerifiedPos || !plan.retractRetestPos || !plan.retractRetestCaution {
			t.Fatalf("verified FP must retract positive and retest evidence: %+v", plan)
		}
	})

	t.Run("opt_in_unattended_retests_on_pending_finding", func(t *testing.T) {
		for _, tc := range []struct {
			verdict  string
			wantKind string
		}{
			{"reproduced", "positive"},
			{"fixed", "caution"},
			{"inconclusive", "caution"},
		} {
			plan := planFindingLessons(findingLessonRow{
				findingID: 15, vulnclass: "idor", summary: "invoice read", severity: "medium",
				status: FindingPending, verificationStatus: VerificationUnverified,
				retestID: 70, verdict: tc.verdict,
			}, LessonExtractOptions{IncludeUnattendedRetests: true}, false)
			if len(plan.add) != 1 || plan.add[0].kind != tc.wantKind || plan.add[0].sourceKind != "retest" {
				t.Fatalf("verdict=%s got %+v, want single %s retest candidate", tc.verdict, plan.add, tc.wantKind)
			}
		}
	})

	t.Run("human_dispositions_supersede_and_retract_verified_evidence", func(t *testing.T) {
		conf := planFindingLessons(findingLessonRow{
			findingID: 16, vulnclass: "xss", summary: "stored", severity: "high", status: FindingConfirmed,
		}, LessonExtractOptions{}, false)
		if !conf.retractVerifiedPos || !conf.retractVerifiedNeg || !conf.retractFindingNeg {
			t.Fatalf("confirmed must supersede verified evidence and retract human negative: %+v", conf)
		}

		fp := planFindingLessons(findingLessonRow{
			findingID: 16, vulnclass: "xss", summary: "stored", severity: "high", status: FindingFalsePositive,
		}, LessonExtractOptions{}, false)
		if !fp.retractFindingPos || !fp.retractVerifiedPos || !fp.retractVerifiedNeg || !fp.retractRetestPos || !fp.retractRetestCaution {
			t.Fatalf("false_positive must retract all positive, verified, and retest evidence: %+v", fp)
		}
	})
}

func TestRSILessonAutoExtractEnabled(t *testing.T) {
	cases := map[string]bool{
		"":         false,
		"off":      false,
		"false":    false,
		"0":        false,
		"nonsense": false,
		"1":        true,
		"true":     true,
		"TRUE":     true,
		"yes":      true,
		"on":       true,
	}
	for raw, want := range cases {
		t.Setenv("ARTEX_RSI_AUTO_EXTRACT", raw)
		if got := RSIAutoExtractEnabled(); got != want {
			t.Fatalf("ARTEX_RSI_AUTO_EXTRACT=%q -> %v, want %v", raw, got, want)
		}
	}
}

func TestTaskLessonsCueRankingAndNoStarvationPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	companyID, _, err := d.Companies().UpsertCompany(fmt.Sprintf("LessonRankCo %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyID) })

	task, err := d.CreateTaskWithOptions(
		"Inspect checkout API for SQL Injection",
		"Find SQL Injection vulnerabilities on the GraphQL service",
		TaskCreateOptions{
			Name:       fmt.Sprintf("lesson-rank-%d", stamp),
			CompanyIDs: []int64{companyID},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "rank task", d.DeleteTask(task.ID)) })

	var assetID int64
	if err := d.QueryRow(`
		INSERT INTO assets(type,url,service_type,service_name,technologies,task_ids,last_seen)
		VALUES ('service',$1,'http','graphql-api',ARRAY['GraphQL','NodeJS'],ARRAY[$2::bigint],now())
		RETURNING id`, fmt.Sprintf("https://rank-%d.invalid/api/graphql", stamp), task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, assetID) })

	// Insert 8 low-support positive lessons with unrelated cues.
	for i := 1; i <= 8; i++ {
		var lid int64
		if err := d.QueryRow(`
			INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
			VALUES ($1,'positive',$2,$3,$4) RETURNING id`,
			fmt.Sprintf("rank-pos-%d-%d", stamp, i),
			fmt.Sprintf("unrelated%d", i),
			fmt.Sprintf("Confirmed unrelated%d: noise", i),
			companyID).Scan(&lid); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, lid) })
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES ($1,'finding',$2,'seed')`, lid, stamp+int64(i)); err != nil {
			t.Fatal(err)
		}
	}

	// Insert 1 high-support negative lesson (support=10) with unrelated cue.
	var negID int64
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'negative','banner','Do not re-report without new mechanics: version banner (prior false_positive)',$2)
		RETURNING id`, fmt.Sprintf("rank-neg-%d", stamp), companyID).Scan(&negID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, negID) })
	for i := 1; i <= 10; i++ {
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES ($1,'finding',$2,'seed')`, negID, stamp+100+int64(i)); err != nil {
			t.Fatal(err)
		}
	}

	// Insert 2 cue-matching lessons (support=1): synonym "sqli" and asset-matched "graphql".
	var sqliID, gqlID int64
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'positive','sqli','Confirmed sqli: union in checkout filter',$2) RETURNING id`,
		fmt.Sprintf("rank-sqli-%d", stamp), companyID).Scan(&sqliID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, sqliID) })
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES ($1,'finding',$2,'seed')`, sqliID, stamp+201); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
		INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,company_id)
		VALUES ($1,'positive','graphql','Confirmed graphql: introspection exposes mutations',$2) RETURNING id`,
		fmt.Sprintf("rank-gql-%d", stamp), companyID).Scan(&gqlID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, gqlID) })
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES ($1,'finding',$2,'seed')`, gqlID, stamp+202); err != nil {
		t.Fatal(err)
	}

	got, err := d.TaskLessons(t.Context(), task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 {
		t.Fatalf("len=%d, want 8", len(got))
	}
	// Top 2 must be cue-matched (graphql & sqli) with positive CueScore.
	top2 := map[int64]bool{got[0].ID: true, got[1].ID: true}
	if !top2[sqliID] || !top2[gqlID] {
		t.Fatalf("expected sqli (%d) and graphql (%d) in top 2, got %+v", sqliID, gqlID, got[:2])
	}
	if got[0].CueScore <= 0 || got[1].CueScore <= 0 {
		t.Fatalf("expected positive CueScore on top 2, got %+v", got[:2])
	}
	// The support=10 negative lesson must not be starved and must outrank unrelated support=1 positives.
	if got[2].ID != negID {
		t.Fatalf("expected high-support negative (%d) right after cue-matched lessons at index 2, got %+v", negID, got[2])
	}
}

func TestExtractLessonsUnattendedVerifiedAndRetestPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson unattended %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("sqli-unattended-%d", stamp)
	label := fmt.Sprintf("boolean blind in filter %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })

	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,poe_level)
		VALUES ($1,$2,'Blind SQLi',$3,'high','pending','unverified',0)
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	// 1. Unverified pending finding produces 0 lessons.
	if n, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil || n != 0 {
		t.Fatalf("unverified pending extract=%d err=%v, want 0 nil", n, err)
	}

	// 2. Machine S1 verification (POE L3) on pending finding extracts a positive finding_verified lesson.
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "verified via bound proof traffic"); err != nil {
		t.Fatal(err)
	}
	if n, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil || n != 1 {
		t.Fatalf("verified pending extract=%d err=%v, want 1 nil", n, err)
	}
	verifiedPos := findLessonByAction(t, d, task.ID, "positive", "Verified", label)
	if verifiedPos.Support != 1 {
		t.Fatalf("verified lesson support=%d, want 1", verifiedPos.Support)
	}

	// 3. Losing S1 verification while still pending retires the finding_verified lesson.
	if err := d.SetFindingVerification(fid, VerificationUnverified, 1, "report changed"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "retired" || support != 0 {
		t.Fatalf("after losing S1 verification: status=%s support=%d, want retired 0", status, support)
	}

	// 4. Re-verifying restores it; subsequent human confirmation supersedes it cleanly without duplicates.
	if err := d.SetFindingVerification(fid, VerificationVerified, 4, "clean-room passed"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "retired" || support != 0 {
		t.Fatalf("verifiedPos should be superseded by confirmed: status=%s support=%d", status, support)
	}
	findLessonByAction(t, d, task.ID, "positive", "Confirmed", label)

	// 5. Opt-in unattended retest extraction on an unverified pending finding, retracted on false_positive.
	cue2 := fmt.Sprintf("idor-unattended-%d", stamp)
	label2 := fmt.Sprintf("invoice read %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue2) })
	var fid2 int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'Invoice IDOR',$3,'medium','pending')
		RETURNING id`, task.ID, cue2, label2).Scan(&fid2); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid2) })
	rid := insertLessonRetestStatus(t, d, fid2, "completed", "reproduced")

	t.Setenv("ARTEX_RSI_AUTO_EXTRACT", "true")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	retestPos := findLessonByAction(t, d, task.ID, "positive", "Reproduced", label2)
	if n := positiveRetestEvidence(t, d, rid); n != 1 {
		t.Fatalf("unattended retest evidence=%d, want 1", n)
	}

	if _, err := d.SetFindingStatus(fid2, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if status, support := lessonStatusSupport(t, d, retestPos.ID); status != "retired" || support != 0 {
		t.Fatalf("unattended retest lesson after FP: status=%s support=%d, want retired 0", status, support)
	}
}

func TestApplyReportVerificationSyncsLessonsAtomicallyPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson verify sync %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("sqli-verify-sync-%d", stamp)
	label := fmt.Sprintf("stacked query in export %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })

	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,poe_level,verification_note)
		VALUES ($1,$2,'Export SQLi',$3,'high','pending','verified',3,'initial S1 proof')
		RETURNING id`, task.ID, cue, label).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	// Seed finding_verified positive evidence via extraction.
	if n, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil || n != 1 {
		t.Fatalf("initial extract=%d err=%v, want 1 nil", n, err)
	}
	verifiedPos := findLessonByAction(t, d, task.ID, "positive", "Verified", label)
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "candidate" || support != 1 {
		t.Fatalf("seeded verifiedPos status=%s support=%d, want candidate 1", status, support)
	}

	// 1. Injected lesson-sync error rolls back ApplyReportVerification atomically.
	injected := errors.New("injected apply verification lesson sync failure")
	prevHook := lessonSyncTxTestHook
	t.Cleanup(func() { lessonSyncTxTestHook = prevHook })
	lessonSyncTxTestHook = func(context.Context, *sql.Tx, int64) error { return injected }

	if _, err := d.ApplyReportVerification(ctx, fid, nil, VerificationUnverified, 2, "downgraded below L3", nil); !errors.Is(err, injected) {
		t.Fatalf("ApplyReportVerification err=%v, want %v", err, injected)
	}
	f, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.VerificationStatus != VerificationVerified || f.PoELevel != 3 || f.VerificationNote != "initial S1 proof" {
		t.Fatalf("finding state leaked after rollback: %+v", f)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "candidate" || support != 1 {
		t.Fatalf("verifiedPos after rollback: status=%s support=%d, want candidate 1", status, support)
	}

	// 2. Downgrading POE below 3 via ApplyReportVerification retracts finding_verified atomically.
	lessonSyncTxTestHook = nil
	if _, err := d.ApplyReportVerification(ctx, fid, nil, VerificationVerified, 2, "POE L2 only", nil); err != nil {
		t.Fatalf("ApplyReportVerification downgrade: %v", err)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "retired" || support != 0 {
		t.Fatalf("verifiedPos after POE<3 downgrade: status=%s support=%d, want retired 0", status, support)
	}
	var liveVerified int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE source_kind='finding_verified' AND source_id=$1 AND withdrawn_at IS NULL`, fid).Scan(&liveVerified); err != nil {
		t.Fatal(err)
	}
	if liveVerified != 0 {
		t.Fatalf("live finding_verified evidence=%d after POE<3 downgrade, want 0", liveVerified)
	}

	// 3. Re-verifying at POE L3 restores positive finding_verified; setting false_positive retracts it and adds negative evidence.
	if _, err := d.ApplyReportVerification(ctx, fid, nil, VerificationVerified, 3, "restored L3 proof", nil); err != nil {
		t.Fatalf("ApplyReportVerification re-verify: %v", err)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "candidate" || support != 1 {
		t.Fatalf("verifiedPos after re-verify: status=%s support=%d, want candidate 1", status, support)
	}
	if _, err := d.ApplyReportVerification(ctx, fid, nil, VerificationFalsePositive, 0, "disproved on recheck", nil); err != nil {
		t.Fatalf("ApplyReportVerification false_positive: %v", err)
	}
	if status, support := lessonStatusSupport(t, d, verifiedPos.ID); status != "retired" || support != 0 {
		t.Fatalf("verifiedPos after verification false_positive: status=%s support=%d, want retired 0", status, support)
	}
	verifiedNeg := findLessonByAction(t, d, task.ID, "negative", "Do not re-report", label)
	if !strings.Contains(verifiedNeg.Action, "(prior verified_false_positive)") {
		t.Fatalf("verifiedNeg action=%q, want (prior verified_false_positive)", verifiedNeg.Action)
	}
	if status, support := lessonStatusSupport(t, d, verifiedNeg.ID); status != "candidate" || support != 1 {
		t.Fatalf("verifiedNeg after verification false_positive: status=%s support=%d, want candidate 1", status, support)
	}

	// 4. Downgrading a reopened finding via ApplyReportVerification does not withdraw human-sourced evidence.
	humanCue := fmt.Sprintf("xss-human-preserved-%d", stamp)
	humanLabel := fmt.Sprintf("stored xss in profile %d", stamp)
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, humanCue) })

	var humanFID int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,poe_level)
		VALUES ($1,$2,'Profile XSS',$3,'high','confirmed','verified',3)
		RETURNING id`, task.ID, humanCue, humanLabel).Scan(&humanFID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, humanFID) })

	if _, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	humanPos := findLessonByAction(t, d, task.ID, "positive", "Confirmed", humanLabel)
	if _, err := d.SetFindingStatus(humanFID, FindingPending); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyReportVerification(ctx, humanFID, nil, VerificationUnverified, 1, "report edited", nil); err != nil {
		t.Fatalf("ApplyReportVerification on reopened finding: %v", err)
	}
	if status, support := lessonStatusSupport(t, d, humanPos.ID); status != "candidate" || support != 1 {
		t.Fatalf("human-sourced lesson withdrawn by verification downgrade: status=%s support=%d, want candidate 1", status, support)
	}
}

func TestLessonSyncLockClassIsDistinct(t *testing.T) {
	if lessonSyncLockClass == taskScopeTurboLockClass {
		t.Fatalf("lessonSyncLockClass collides with taskScopeTurboLockClass (%#x)", lessonSyncLockClass)
	}
	if lessonSyncLockClass == explorationGraphMutationLockClass {
		t.Fatalf("lessonSyncLockClass collides with explorationGraphMutationLockClass (%#x)", lessonSyncLockClass)
	}
	for _, tc := range []struct {
		taskID int64
		want   int32
	}{
		{taskID: 1, want: 1},
		{taskID: 2147483646, want: 2147483646},
		{taskID: 2147483647, want: 0},
		{taskID: 2147483648, want: 1},
		{taskID: 1<<40 + 7, want: int32((int64(1)<<40 + 7) % 2147483647)},
	} {
		if got := lessonSyncLockObjID(tc.taskID); got != tc.want {
			t.Fatalf("lessonSyncLockObjID(%d) = %d, want %d", tc.taskID, got, tc.want)
		}
	}
}

func hasLessonSyncLockWaiter(t *testing.T, d *DB, taskID int64) bool {
	t.Helper()
	var seen bool
	err := d.QueryRow(`SELECT EXISTS (
  SELECT 1 FROM pg_locks
  WHERE locktype = 'advisory'
    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
    AND objsubid = 2
    AND classid::int4 = $1::int4
    AND objid::int4 = ($2::bigint % 2147483647)::int4
    AND NOT granted
)`, lessonSyncLockClass, taskID).Scan(&seen)
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

func liveVerifiedEvidenceCount(t *testing.T, d *DB, findingID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE source_kind='finding_verified' AND source_id=$1 AND withdrawn_at IS NULL`, findingID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestApplyReportVerificationConcurrentSyncDoesNotRestoreWithdrawnPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()

	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("lesson verify race %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	cueA := fmt.Sprintf("sqli-race-a-%d", stamp)
	labelA := fmt.Sprintf("blind sqli in invoice export %d", stamp)
	cueB := fmt.Sprintf("ssrf-race-b-%d", stamp)
	labelB := fmt.Sprintf("ssrf in webhook preview %d", stamp)
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue IN ($1,$2)`, cueA, cueB)
	})

	var findingA, findingB int64
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,poe_level,verification_note)
		VALUES ($1,$2,'Invoice SQLi',$3,'high','pending','verified',3,'initial S1 proof A')
		RETURNING id`, task.ID, cueA, labelA).Scan(&findingA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, findingA) })

	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,poe_level,verification_note)
		VALUES ($1,$2,'Webhook SSRF',$3,'high','pending','verified',3,'initial S1 proof B')
		RETURNING id`, task.ID, cueB, labelB).Scan(&findingB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, findingB) })

	// Seed live finding_verified positive lessons for both findings.
	if n, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil || n != 2 {
		t.Fatalf("initial extract=%d err=%v, want 2 nil", n, err)
	}
	lessonA := findLessonByAction(t, d, task.ID, "positive", "Verified", labelA)
	lessonB := findLessonByAction(t, d, task.ID, "positive", "Verified", labelB)
	if status, support := lessonStatusSupport(t, d, lessonA.ID); status != "candidate" || support != 1 {
		t.Fatalf("seeded lessonA: status=%s support=%d, want candidate 1", status, support)
	}
	if status, support := lessonStatusSupport(t, d, lessonB.ID); status != "candidate" || support != 1 {
		t.Fatalf("seeded lessonB: status=%s support=%d, want candidate 1", status, support)
	}

	type txTagKey struct{}

	runSerializedPair := func(
		t *testing.T,
		firstName string, firstFn func(context.Context) error,
		secondName string, secondFn func(context.Context) error,
	) {
		t.Helper()
		subCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		firstAfterRead := make(chan struct{})
		releaseFirst := make(chan struct{})
		firstDone := make(chan error, 1)
		secondDone := make(chan error, 1)
		var wg sync.WaitGroup

		prevHook := lessonSyncAfterFindingsReadHook
		lessonSyncAfterFindingsReadHook = func(hctx context.Context, _ *sql.Tx, tid int64) error {
			if tid == task.ID && hctx.Value(txTagKey{}) == firstName {
				close(firstAfterRead)
				select {
				case <-releaseFirst:
				case <-hctx.Done():
					return hctx.Err()
				}
			}
			return nil
		}
		var releaseOnce sync.Once
		unblockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
		defer func() {
			unblockFirst()
			cancel()
			wg.Wait()
			lessonSyncAfterFindingsReadHook = prevHook
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			firstDone <- firstFn(context.WithValue(subCtx, txTagKey{}, firstName))
		}()

		select {
		case <-firstAfterRead:
		case err := <-firstDone:
			t.Fatalf("%s finished before hitting after-read hook: err=%v", firstName, err)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s to pause after findings read", firstName)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			secondDone <- secondFn(context.WithValue(subCtx, txTagKey{}, secondName))
		}()

		var secondFinishedEarly, secondBlockedOnLock bool
		var secondErr error
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case secondErr = <-secondDone:
				secondFinishedEarly = true
			default:
			}
			if secondFinishedEarly {
				break
			}
			if hasLessonSyncLockWaiter(t, d, task.ID) {
				secondBlockedOnLock = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		unblockFirst()

		firstErr := <-firstDone
		if !secondFinishedEarly {
			secondErr = <-secondDone
		}
		if firstErr != nil {
			t.Fatalf("%s err=%v, want nil", firstName, firstErr)
		}
		if secondErr != nil {
			t.Fatalf("%s err=%v, want nil", secondName, secondErr)
		}
		if secondFinishedEarly {
			t.Errorf("%s committed while %s was paused after findings read; expected serialization on per-task advisory lock", secondName, firstName)
		} else if !secondBlockedOnLock {
			t.Errorf("timed out observing %s waiting on per-task lesson advisory lock", secondName)
		}
	}

	assertAWithdrawnBLive := func(t *testing.T, label string) {
		t.Helper()
		if liveA := liveVerifiedEvidenceCount(t, d, findingA); liveA != 0 {
			t.Fatalf("%s: findingA live finding_verified evidence=%d, want 0", label, liveA)
		}
		if status, support := lessonStatusSupport(t, d, lessonA.ID); status != "retired" || support != 0 {
			t.Fatalf("%s: lessonA status=%s support=%d, want retired 0", label, status, support)
		}
		if liveB := liveVerifiedEvidenceCount(t, d, findingB); liveB != 1 {
			t.Fatalf("%s: findingB live finding_verified evidence=%d, want 1", label, liveB)
		}
		if status, support := lessonStatusSupport(t, d, lessonB.ID); status != "candidate" || support != 1 {
			t.Fatalf("%s: lessonB status=%s support=%d, want candidate 1", label, status, support)
		}
	}

	// Case 1: B pauses right after reading findings (while A is still verified
	// in B's snapshot), A concurrently attempts to downgrade and withdraw its
	// finding_verified evidence, then B resumes. Per-task advisory locking
	// forces A to serialize behind B so B finishes first and A's reconciliation
	// then withdraws A's evidence cleanly (never restored by B).
	t.Run("b_paused_after_findings_read_cannot_restore_withdrawn_a", func(t *testing.T) {
		runSerializedPair(
			t,
			"B", func(c context.Context) error {
				_, err := d.ApplyReportVerification(c, findingB, nil, VerificationVerified, 3, "concurrent save B", nil)
				return err
			},
			"A", func(c context.Context) error {
				_, err := d.ApplyReportVerification(c, findingA, nil, VerificationUnverified, 1, "downgrade A", nil)
				return err
			},
		)
		assertAWithdrawnBLive(t, "case 1 (B paused after findings read)")
	})

	// Case 2: A downgrades findingA and pauses right after its findings read;
	// B concurrently saves findingB and must block on the per-task advisory
	// lock before reading findings, then observe A's committed downgrade once
	// A commits.
	t.Run("a_downgrade_serializes_concurrent_b_before_findings_read", func(t *testing.T) {
		if _, err := d.ApplyReportVerification(ctx, findingA, nil, VerificationVerified, 3, "re-verify A", nil); err != nil {
			t.Fatalf("re-verify A: %v", err)
		}
		if status, support := lessonStatusSupport(t, d, lessonA.ID); status != "candidate" || support != 1 {
			t.Fatalf("re-seeded lessonA: status=%s support=%d, want candidate 1", status, support)
		}
		runSerializedPair(
			t,
			"A", func(c context.Context) error {
				_, err := d.ApplyReportVerification(c, findingA, nil, VerificationUnverified, 1, "downgrade A case 2", nil)
				return err
			},
			"B", func(c context.Context) error {
				_, err := d.ApplyReportVerification(c, findingB, nil, VerificationVerified, 3, "concurrent save B case 2", nil)
				return err
			},
		)
		assertAWithdrawnBLive(t, "case 2 (A paused after findings read)")
	})

	// Case 3: Standalone ExtractLessonsForTask (non-Tx entry point) wraps its
	// reconciliation in a transaction so pg_advisory_xact_lock stays held across
	// the findings read and evidence writes instead of auto-committing early.
	t.Run("standalone_extract_holds_tx_lock_against_concurrent_downgrade", func(t *testing.T) {
		if _, err := d.ApplyReportVerification(ctx, findingA, nil, VerificationVerified, 3, "re-verify A case 3", nil); err != nil {
			t.Fatalf("re-verify A: %v", err)
		}
		if status, support := lessonStatusSupport(t, d, lessonA.ID); status != "candidate" || support != 1 {
			t.Fatalf("re-seeded lessonA: status=%s support=%d, want candidate 1", status, support)
		}
		runSerializedPair(
			t,
			"extract", func(c context.Context) error {
				_, err := d.ExtractLessonsForTask(c, task.ID)
				return err
			},
			"A", func(c context.Context) error {
				_, err := d.ApplyReportVerification(c, findingA, nil, VerificationUnverified, 1, "downgrade A case 3", nil)
				return err
			},
		)
		assertAWithdrawnBLive(t, "case 3 (standalone ExtractLessonsForTask)")
	})
}

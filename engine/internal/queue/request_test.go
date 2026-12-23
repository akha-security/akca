package queue

import (
	"fmt"
	"sync"
	"testing"
)

func TestRequestQueuePriorityAndTieBreaking(t *testing.T) {
	q := NewRequestQueue()
	if _, ok := q.Dequeue(); ok {
		t.Fatal("expected empty queue dequeue to return false")
	}

	items := []Item{
		{URL: "https://example.test/z", Method: "GET", Priority: 1},
		{URL: "https://example.test/b", Method: "GET", Priority: 5},
		{URL: "https://example.test/a", Method: "GET", Priority: 5},
		{URL: "https://example.test/m", Method: "GET", Priority: 10},
	}
	for _, it := range items {
		if !q.Enqueue(it) {
			t.Fatalf("expected enqueue of %s to succeed", it.URL)
		}
	}
	if got := q.Len(); got != 4 {
		t.Fatalf("Len() = %d, want 4", got)
	}
	if snap := q.Snapshot(); len(snap) != 4 {
		t.Fatalf("Snapshot() len = %d, want 4", len(snap))
	}

	wantOrder := []string{
		"https://example.test/m",
		"https://example.test/a",
		"https://example.test/b",
		"https://example.test/z",
	}
	for _, want := range wantOrder {
		got, ok := q.Dequeue()
		if !ok {
			t.Fatalf("unexpected empty queue before %s", want)
		}
		if got.URL != want {
			t.Fatalf("Dequeue() URL = %q, want %q", got.URL, want)
		}
	}
	if q.Len() != 0 {
		t.Fatalf("Len() = %d after draining, want 0", q.Len())
	}
}

func TestRequestQueueDeduplicationByMethodAndURL(t *testing.T) {
	q := NewRequestQueue()
	if !q.Enqueue(Item{URL: "https://example.test/items", Method: "GET", Priority: 1}) {
		t.Fatal("first GET enqueue failed")
	}
	if q.Enqueue(Item{URL: "https://example.test/items", Method: "GET", Priority: 99}) {
		t.Fatal("duplicate GET enqueue should be rejected")
	}
	if !q.Enqueue(Item{URL: "https://example.test/items", Method: "POST", Priority: 2}) {
		t.Fatal("same URL with different HTTP method should be accepted")
	}
	if q.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", q.Len())
	}
}

func TestRequestQueueConcurrentAccess(t *testing.T) {
	q := NewRequestQueue()
	const workers = 8
	const perWorker = 25

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				q.Enqueue(Item{
					URL:      fmt.Sprintf("https://example.test/w%d/%d", workerID, i),
					Method:   "GET",
					Priority: i,
				})
			}
		}(w)
	}
	wg.Wait()

	if got, want := q.Len(), workers*perWorker; got != want {
		t.Fatalf("Len() = %d, want %d", got, want)
	}
	count := 0
	for {
		if _, ok := q.Dequeue(); !ok {
			break
		}
		count++
	}
	if count != workers*perWorker {
		t.Fatalf("dequeued %d items, want %d", count, workers*perWorker)
	}
}

func TestRequeueRestoresDequeuedItem(t *testing.T) {
	q := NewRequestQueue()
	item := Item{URL: "https://example.test/requeue", Method: "GET", Priority: 10}
	if !q.Enqueue(item) {
		t.Fatal("initial enqueue failed")
	}
	got, ok := q.Dequeue()
	if !ok || got.URL != item.URL {
		t.Fatalf("dequeue failed: ok=%v item=%+v", ok, got)
	}
	if q.Len() != 0 {
		t.Fatalf("expected empty queue after dequeue, got %d", q.Len())
	}
	q.Requeue(got)
	if q.Len() != 1 {
		t.Fatalf("Len() after Requeue = %d, want 1", q.Len())
	}
	again, ok := q.Dequeue()
	if !ok || again.URL != item.URL {
		t.Fatalf("second dequeue failed: ok=%v item=%+v", ok, again)
	}
}

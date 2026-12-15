package secrets

import (
	"fmt"
	"sync"
	"testing"
)

func TestRegressionConcurrentFirstKeyPublication(t *testing.T) {
	dir := t.TempDir()
	start := make(chan struct{})
	errs := make(chan error, 32)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			s := NewStore("encrypted_disk", dir)
			value := fmt.Sprintf("fixture-%d", i)
			ref, err := s.Put("concurrent", []byte(value))
			if err != nil {
				errs <- err
				return
			}
			got, err := s.Get(ref)
			if err != nil {
				errs <- err
				return
			}
			if string(got) != value {
				errs <- fmt.Errorf("wrong key read")
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

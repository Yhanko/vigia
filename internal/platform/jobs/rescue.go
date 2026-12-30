package jobs

import (
	"context"
	"fmt"

	"github.com/riverqueue/river"
)

// AddRescueOnly tells the worker process about a job kind that another process
// works. The worker is River's leader: without this it would discard, instead
// of retry, a job of that kind left behind by a killed process.
//
// The kind's real worker must use River's default Timeout, or the leader may
// rescue a job that is still running.
func AddRescueOnly[T river.JobArgs](workers *river.Workers) {
	river.AddWorker(workers, rescueOnlyWorker[T]{})
}

type rescueOnlyWorker[T river.JobArgs] struct{ river.WorkerDefaults[T] }

// Work only runs if a job was inserted in a queue of the wrong process.
func (rescueOnlyWorker[T]) Work(_ context.Context, job *river.Job[T]) error {
	return fmt.Errorf("jobs: kind %q reached queue %q, which this process does not serve", job.Kind, job.Queue)
}

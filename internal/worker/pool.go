package worker

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Job represents a work item
type Job struct {
	ID       int64
	Password string
}

// Result represents the result of processing a job
type Result struct {
	Job      Job
	Found    bool
	Hash     string
	Duration time.Duration
	Error    error
}

// Pool manages a pool of workers
type Pool struct {
	workers     int
	jobQueue    chan Job
	resultQueue chan Result
	wg          sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
	
	// Statistics
	processed   atomic.Int64
	found       atomic.Int64
	startTime   time.Time
	
	// Worker function
	workerFunc func(context.Context, Job) Result
}

// NewPool creates a new worker pool
func NewPool(workers int, queueSize int, workerFunc func(context.Context, Job) Result) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	
	return &Pool{
		workers:     workers,
		jobQueue:    make(chan Job, queueSize),
		resultQueue: make(chan Result, queueSize),
		ctx:         ctx,
		cancel:      cancel,
		workerFunc:  workerFunc,
		startTime:   time.Now(),
	}
}

// Start starts the worker pool
func (p *Pool) Start() {
	for i := 0; i < p.workers; i++ {
		p.wg.Add(1)
		go p.worker(i)
	}
}

// worker is the worker goroutine
func (p *Pool) worker(id int) {
	defer p.wg.Done()
	
	for {
		select {
		case <-p.ctx.Done():
			return
		case job, ok := <-p.jobQueue:
			if !ok {
				return
			}
			
			// Process the job
			result := p.workerFunc(p.ctx, job)
			
			// Update statistics
			p.processed.Add(1)
			if result.Found {
				p.found.Add(1)
			}
			
			// Send result
			select {
			case p.resultQueue <- result:
			case <-p.ctx.Done():
				return
			}
		}
	}
}

// Submit submits a job to the pool
func (p *Pool) Submit(job Job) bool {
	select {
	case <-p.ctx.Done():
		return false
	case p.jobQueue <- job:
		return true
	}
}

// Results returns the result channel
func (p *Pool) Results() <-chan Result {
	return p.resultQueue
}

// Stop stops the worker pool gracefully
func (p *Pool) Stop() {
	close(p.jobQueue)
	p.wg.Wait()
	close(p.resultQueue)
}

// Cancel cancels all workers immediately
func (p *Pool) Cancel() {
	p.cancel()
	p.wg.Wait()
	close(p.resultQueue)
}

// Stats returns current pool statistics
func (p *Pool) Stats() PoolStats {
	elapsed := time.Since(p.startTime)
	processed := p.processed.Load()
	found := p.found.Load()
	
	var rate float64
	if elapsed.Seconds() > 0 {
		rate = float64(processed) / elapsed.Seconds()
	}
	
	return PoolStats{
		Workers:      p.workers,
		Processed:    processed,
		Found:        found,
		Elapsed:      elapsed,
		Rate:         rate,
		QueueSize:    len(p.jobQueue),
		ResultsQueue: len(p.resultQueue),
	}
}

// PoolStats contains pool statistics
type PoolStats struct {
	Workers      int
	Processed    int64
	Found        int64
	Elapsed      time.Duration
	Rate         float64 // passwords per second
	QueueSize    int
	ResultsQueue int
}

// PriorityPool is a worker pool with priority support
type PriorityPool struct {
	pool           *Pool
	highPriority   chan Job
	normalPriority chan Job
	lowPriority    chan Job
}

// NewPriorityPool creates a new priority worker pool
func NewPriorityPool(workers int, queueSize int, workerFunc func(context.Context, Job) Result) *PriorityPool {
	pool := NewPool(workers, queueSize, workerFunc)
	
	pp := &PriorityPool{
		pool:           pool,
		highPriority:   make(chan Job, queueSize/3),
		normalPriority: make(chan Job, queueSize/3),
		lowPriority:    make(chan Job, queueSize/3),
	}
	
	// Start priority dispatcher
	go pp.dispatcher()
	
	return pp
}

// dispatcher dispatches jobs based on priority
func (pp *PriorityPool) dispatcher() {
	for {
		select {
		case <-pp.pool.ctx.Done():
			return
		case job := <-pp.highPriority:
			pp.pool.Submit(job)
		case job := <-pp.normalPriority:
			// Check if high priority queue is empty
			select {
			case job := <-pp.highPriority:
				pp.pool.Submit(job)
			default:
				pp.pool.Submit(job)
			}
		case job := <-pp.lowPriority:
			// Check if other queues are empty
			select {
			case job := <-pp.highPriority:
				pp.pool.Submit(job)
			case job := <-pp.normalPriority:
				pp.pool.Submit(job)
			default:
				pp.pool.Submit(job)
			}
		}
	}
}

// SubmitHigh submits a high priority job
func (pp *PriorityPool) SubmitHigh(job Job) bool {
	select {
	case <-pp.pool.ctx.Done():
		return false
	case pp.highPriority <- job:
		return true
	}
}

// SubmitNormal submits a normal priority job
func (pp *PriorityPool) SubmitNormal(job Job) bool {
	select {
	case <-pp.pool.ctx.Done():
		return false
	case pp.normalPriority <- job:
		return true
	}
}

// SubmitLow submits a low priority job
func (pp *PriorityPool) SubmitLow(job Job) bool {
	select {
	case <-pp.pool.ctx.Done():
		return false
	case pp.lowPriority <- job:
		return true
	}
}

// Start starts the priority pool
func (pp *PriorityPool) Start() {
	pp.pool.Start()
}

// Stop stops the priority pool
func (pp *PriorityPool) Stop() {
	close(pp.highPriority)
	close(pp.normalPriority)
	close(pp.lowPriority)
	pp.pool.Stop()
}

// Results returns the result channel
func (pp *PriorityPool) Results() <-chan Result {
	return pp.pool.Results()
}

// Stats returns pool statistics
func (pp *PriorityPool) Stats() PoolStats {
	return pp.pool.Stats()
}
package sinks

const defaultMaxBatchBytes = 2 << 20 // 2 MiB

// sliceBatches partitions items into sequential chunks respecting both maxCount
// and maxBytes (measured via sizeFn). Any single item whose size exceeds maxBytes
// is flushed solo as a 1-element chunk so delivery never stalls.
func sliceBatches[T any](items []T, maxCount int, maxBytes int, sizeFn func(T) int) [][]T {
	if len(items) == 0 {
		return nil
	}
	if maxCount <= 0 {
		maxCount = defaultMaxBatchSize
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxBatchBytes
	}

	var batches [][]T
	start := 0
	curBytes := 0
	for i, item := range items {
		sz := 0
		if sizeFn != nil {
			sz = sizeFn(item)
			if sz < 0 {
				sz = 0
			}
		}
		if i > start && (i-start >= maxCount || curBytes+sz > maxBytes) {
			batches = append(batches, items[start:i])
			start = i
			curBytes = 0
		}
		curBytes += sz
	}
	if start < len(items) {
		batches = append(batches, items[start:])
	}
	return batches
}

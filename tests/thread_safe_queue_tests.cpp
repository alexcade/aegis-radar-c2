#include "common/concurrency/thread_safe_queue.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <numeric>
#include <thread>
#include <vector>

namespace aegis::common {
namespace {

TEST(ThreadSafeQueueTest, PreservesFifoOrderAndTryPopOnEmpty) {
    ThreadSafeQueue<int> queue;

    EXPECT_TRUE(queue.empty());
    EXPECT_FALSE(queue.tryPop().has_value());

    queue.push(10);
    queue.push(20);
    queue.push(30);

    EXPECT_EQ(queue.size(), 3U);
    EXPECT_EQ(queue.tryPop(), 10);
    EXPECT_EQ(queue.tryPop(), 20);
    EXPECT_EQ(queue.tryPop(), 30);
    EXPECT_FALSE(queue.tryPop().has_value());
}

TEST(ThreadSafeQueueTest, MultiThreadedProducerConsumerReceivesAllItems) {
    ThreadSafeQueue<int> queue;
    constexpr int kItemCount = 1000;

    std::atomic<long long> consumedSum{0};
    std::atomic<int> consumedCount{0};

    std::thread consumer([&]() {
        while (auto item = queue.waitPop()) {
            consumedSum.fetch_add(*item, std::memory_order_relaxed);
            consumedCount.fetch_add(1, std::memory_order_relaxed);
        }
    });

    std::thread producer([&]() {
        for (int i = 1; i <= kItemCount; ++i) {
            queue.push(i);
        }
        queue.shutdown();
    });

    producer.join();
    consumer.join();

    const long long expectedSum = static_cast<long long>(kItemCount) * (kItemCount + 1) / 2;
    EXPECT_EQ(consumedCount.load(), kItemCount);
    EXPECT_EQ(consumedSum.load(), expectedSum);
}

TEST(ThreadSafeQueueTest, ShutdownUnblocksWaitingConsumer) {
    ThreadSafeQueue<int> queue;
    std::atomic<bool> exited{false};

    std::thread consumer([&]() {
        const auto result = queue.waitPop();
        EXPECT_FALSE(result.has_value());
        exited.store(true);
    });

    queue.shutdown();
    consumer.join();

    EXPECT_TRUE(exited.load());
}

} // namespace
} // namespace aegis::common

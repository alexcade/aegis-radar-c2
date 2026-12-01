#include "common/concurrency/thread_safe_queue.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <thread>

using namespace std;
using namespace aegis::common;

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
    const int kItemCount = 1000;

    atomic<long long> consumedSum{0};
    atomic<int> consumedCount{0};

    thread consumer([&]() {
        while (auto item = queue.waitPop()) {
            consumedSum += *item;
            consumedCount += 1;
        }
    });

    thread producer([&]() {
        for (int i = 1; i <= kItemCount; ++i) {
            queue.push(i);
        }
        queue.shutdown();
    });

    producer.join();
    consumer.join();

    long long expectedSum = static_cast<long long>(kItemCount) * (kItemCount + 1) / 2;
    EXPECT_EQ(consumedCount.load(), kItemCount);
    EXPECT_EQ(consumedSum.load(), expectedSum);
}

TEST(ThreadSafeQueueTest, ShutdownUnblocksWaitingConsumer) {
    ThreadSafeQueue<int> queue;
    atomic<bool> exited{false};

    thread consumer([&]() {
        auto result = queue.waitPop();
        EXPECT_FALSE(result.has_value());
        exited = true;
    });

    queue.shutdown();
    consumer.join();

    EXPECT_TRUE(exited.load());
}

} // namespace

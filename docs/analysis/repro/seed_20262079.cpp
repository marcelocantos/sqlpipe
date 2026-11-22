// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
// Analysis-only replay: reuse the unmodified shipped fixture, not its assertions.
#define DOCTEST_CONFIG_IMPLEMENT
#include "../../../tests/test_convergence_interleave.cpp"
#include <iostream>

static void status(World& world) {
    std::cout << " M=" << world.master.current_seq();
    for (int i = 0; i < World::kReplicas; ++i)
        std::cout << " R" << i << '=' << static_cast<int>(world.replica[i]->state())
                  << '/' << world.replica[i]->current_seq();
    std::cout << " queued=" << world.queue.size() << '\n';
}

static void describe(const Message& message) {
    std::visit([](const auto& msg) {
        using T = std::decay_t<decltype(msg)>;
        if constexpr (std::is_same_v<T, ChangesetMsg>) std::cout << "Changeset(" << msg.seq << ')';
        else if constexpr (std::is_same_v<T, DiffReadyMsg>) std::cout << "DiffReady(" << msg.seq << ')';
        else if constexpr (std::is_same_v<T, AckMsg>) std::cout << "Ack(" << msg.seq << ')';
        else if constexpr (std::is_same_v<T, NeedBucketsMsg>) std::cout << "NeedBuckets(" << msg.ranges.size() << ')';
        else if constexpr (std::is_same_v<T, RowHashesMsg>) std::cout << "RowHashes(" << msg.entries.size() << ')';
        else if constexpr (std::is_same_v<T, BucketHashesMsg>) std::cout << "BucketHashes(" << msg.last_seq << ')';
        else if constexpr (std::is_same_v<T, ErrorMsg>) std::cout << "Error(" << static_cast<int>(msg.code) << ')';
        else std::cout << "Hello";
    }, message);
}

static bool deliver(World& world, const Packet& packet) {
    std::cout << "  deliver " << (packet.to_master ? "to M from R" : "to R") << packet.replica << ' ';
    describe(packet.msg);
    const auto before = world.queue.size();
    const bool accepted = world.deliver(packet);
    std::cout << (accepted ? " accepted" : " deferred");
    status(world);
    for (auto i = before; i < world.queue.size(); ++i) {
        std::cout << "    emits "; describe(world.queue[i].msg); std::cout << '\n';
    }
    return accepted;
}

static bool drain(World& world) {
    bool progress = true;
    while (progress) {
        progress = false;
        std::vector<Packet> deferred, pending;
        pending.swap(world.queue);
        for (const auto& packet : pending) {
            if (deliver(world, packet)) progress = true;
            else deferred.push_back(packet);
        }
        world.queue.insert(world.queue.end(), deferred.begin(), deferred.end());
    }
    return world.queue.empty();
}

static bool replay_seed() {
    constexpr std::uint32_t seed = 20262079;
    World world(seed);
    enum class Act { Write, Schema, Flush, Converge, Deliver };
    const Act acts[] = {Act::Write, Act::Write, Act::Write, Act::Write, Act::Schema,
        Act::Flush, Act::Flush, Act::Flush, Act::Converge, Act::Converge,
        Act::Deliver, Act::Deliver, Act::Deliver, Act::Deliver, Act::Deliver, Act::Deliver};
    for (int step = 0; step < 80; ++step) {
        std::cout << "STEP " << step << ' ';
        switch (acts[static_cast<std::size_t>(world.roll(static_cast<int>(std::size(acts))))]) {
        case Act::Write: std::cout << "write"; world.write(); break;
        case Act::Schema: std::cout << "schema"; world.schema_change(); break;
        case Act::Flush: std::cout << "flush"; world.flush(); break;
        case Act::Converge: {
            const int replica = world.roll(World::kReplicas);
            std::cout << "converge R" << replica; world.converge(replica); break;
        }
        case Act::Deliver: {
            std::cout << "deliver\n";
            if (world.queue.empty()) break;
            const int index = world.roll(static_cast<int>(world.queue.size()));
            const int fate = world.roll(10);
            if (fate == 0) { world.queue.push_back(world.queue[static_cast<std::size_t>(index)]); std::cout << " duplicate\n"; }
            else if (fate == 1) { std::cout << " hold\n"; break; }
            Packet packet = world.queue[static_cast<std::size_t>(index)];
            world.queue.erase(world.queue.begin() + index);
            if (!deliver(world, packet)) world.queue.push_back(std::move(packet));
            break;
        }
        }
        status(world);
    }
    std::cout << "FINAL FLUSH/DRAIN\n"; world.flush(); drain(world);
    for (int round = 0; round < 8; ++round) {
        std::cout << "REPAIR " << round << '\n';
        for (int i = 0; i < World::kReplicas; ++i) { world.converge(i); drain(world); }
    }
    status(world);
    const bool stuck = world.replica[1]->state() == Replica::State::DiffRows;
    std::cout << "seed=" << seed << " reproduced=" << stuck << '\n';
    world.queue.clear();
    for (int i = 0; i < World::kReplicas; ++i) world.replica[i]->reset();
    world.repair();
    const bool recovered = snapshot(world.master_db.db) == snapshot(world.replica_db[0].db)
        && snapshot(world.master_db.db) == snapshot(world.replica_db[1].db);
    std::cout << "reset-and-fresh-round recovered=" << recovered << '\n';
    return stuck && recovered;
}

static bool replay_equal_sequence() {
    DB source, target;
    constexpr auto schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)";
    source.exec(schema); target.exec(schema);
    MasterConfig config;
    config.exclusive_replica = true;
    config.changeset_queue_size = 0;
    Master master(source.db, config);
    Replica replica(target.db);
    sync_handshake(master, replica);
    auto round = [&]() {
        std::optional<DiffReadyMsg> captured;
        std::vector<Message> pending;
        for (const auto& out : replica.converge()) pending.push_back(out.msg);
        bool toward_master = true;
        while (!pending.empty()) {
            std::vector<Message> next;
            for (const auto& message : pending) {
                if (toward_master) {
                    for (const auto& out : master.handle_message(message)) next.push_back(out.msg);
                } else {
                    if (auto diff = std::get_if<DiffReadyMsg>(&message)) captured = *diff;
                    for (const auto& out : replica.handle_message(message).messages) next.push_back(out.msg);
                }
            }
            pending.swap(next); toward_master = !toward_master;
        }
        return captured.value();
    };
    source.exec("INSERT INTO t VALUES (1, 'first')");
    const auto older = round();
    source.exec("UPDATE t SET val = 'second' WHERE id = 1");
    const auto newer = round();
    const bool matched = snapshot(source.db) == snapshot(target.db);
    replica.handle_message(Message{older});
    const bool reverted = snapshot(source.db) != snapshot(target.db);
    std::cout << "equal-sequence replay older=" << older.seq << " newer=" << newer.seq
              << " matched-before=" << matched << " diverged-after=" << reverted
              << " final-seq=" << replica.current_seq()
              << " state=" << static_cast<int>(replica.state()) << '\n';
    return matched && reverted;
}

static bool replay_duplicate_need() {
    DB source, target;
    constexpr auto schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)";
    source.exec(schema); target.exec(schema);
    Master master(source.db);
    Replica replica(target.db);
    sync_handshake(master, replica);
    const auto bucket = replica.converge();
    const auto reply = master.handle_message(bucket.front().msg);
    for (const auto& out : reply) replica.handle_message(out.msg);
    const bool live_before = replica.state() == Replica::State::Live;
    const auto response = replica.handle_message(reply.front().msg);
    const bool stuck = replica.state() == Replica::State::DiffRows && response.messages.empty();
    std::cout << "duplicate-empty-NeedBuckets live-before=" << live_before
              << " stuck-after=" << stuck << '\n';
    return live_before && stuck;
}

int main() {
    const bool seed = replay_seed();
    const bool equal_sequence = replay_equal_sequence();
    const bool duplicate_need = replay_duplicate_need();
    return seed && equal_sequence && duplicate_need ? 0 : 1;
}

// Runs a lock/unlock operation on a worker thread and exposes its progress to the UI.
#pragma once

#include "ChaffCore.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

class Job : public chaff::Progress {
public:
    ~Job() override;

    // `work` runs on the worker thread and may throw. `onSuccess` runs on the UI thread.
    void Start(std::string title, std::function<void(Job&)> work, std::function<void()> onSuccess);

    bool Active() const { return m_active; }
    void Cancel() { m_cancel = true; }

    // UI thread: call once per frame. When the job finished, joins the worker, runs onSuccess
    // and returns true. `error` is set (and onSuccess skipped) if the work threw.
    bool Poll(std::string& error, bool& cancelled);

    const std::string& Title() const { return m_title; }
    void Snapshot(std::string& stage, double& fraction) const;
    double ElapsedSeconds() const;

    // chaff::Progress
    void Report(const std::string& stage, double fraction) override;
    bool Cancelled() const override { return m_cancel; }

private:
    std::thread m_thread;
    std::atomic<bool> m_active{ false };
    std::atomic<bool> m_finished{ false };
    std::atomic<bool> m_cancel{ false };

    mutable std::mutex m_mutex;
    std::string m_stage;
    double m_fraction = 0.0;

    std::chrono::steady_clock::time_point m_start;
    std::string m_title;
    std::string m_error;
    bool m_wasCancelled = false;
    std::function<void()> m_onSuccess;
};

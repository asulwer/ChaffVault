#include "Job.h"

#include <exception>
#include <new>

Job::~Job()
{
    m_cancel = true;
    if (m_thread.joinable()) m_thread.join();
}

void Job::Start(std::string title, std::function<void(Job&)> work, std::function<void()> onSuccess)
{
    if (m_active) return;
    if (m_thread.joinable()) m_thread.join();

    m_title = std::move(title);
    m_onSuccess = std::move(onSuccess);
    m_error.clear();
    m_wasCancelled = false;
    m_cancel = false;
    m_finished = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stage = "Starting";
        m_fraction = 0.0;
    }
    m_start = std::chrono::steady_clock::now();
    m_active = true;

    m_thread = std::thread([this, work = std::move(work)] {
        try {
            work(*this);
        } catch (const chaff::Cancelled&) {
            m_wasCancelled = true;
        } catch (const std::bad_alloc&) {
            m_error = "Not enough memory to complete the operation.";
        } catch (const std::exception& e) {
            m_error = e.what();
        } catch (...) {
            m_error = "Unknown error.";
        }
        m_finished = true;
    });
}

bool Job::Poll(std::string& error, bool& cancelled)
{
    if (!m_active || !m_finished) return false;
    m_thread.join();
    m_active = false;

    error = m_error;
    cancelled = m_wasCancelled;
    if (error.empty() && !cancelled && m_onSuccess) m_onSuccess();
    m_onSuccess = nullptr;
    return true;
}

void Job::Snapshot(std::string& stage, double& fraction) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    stage = m_stage;
    fraction = m_fraction;
}

double Job::ElapsedSeconds() const
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - m_start).count();
}

void Job::Report(const std::string& stage, double fraction)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_stage = stage;
    m_fraction = fraction;
}

/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "static_subscriber_connection.h"

#include "ability_manager_helper.h"
#include "event_log_wrapper.h"
#include "event_report.h"

namespace OHOS {
namespace EventFwk {
StaticSubscriberConnection::~StaticSubscriberConnection()
{
    auto queue = std::move(staticNotifyQueue_);
    if (queue) {
        ffrt::submit([queue]() {});
    }
}

void StaticSubscriberConnection::OnAbilityConnectDone(
    const AppExecFwk::ElementName &element, const sptr<IRemoteObject> &remoteObject, int resultCode)
{
    std::vector<CommonEventData> pendingEvents;
    bool connectFailed = false;
    {
        std::lock_guard<ffrt::recursive_mutex> lock(mutex_);
        if (disconnected_.load()) {
            EVENT_LOGW(LOG_TAG_STATIC, "Connection already disconnected, ignore late connect callback");
            return;
        }
        InitProxy(remoteObject);
        std::string bundleName = element.GetURI();
        EVENT_LOGI(LOG_TAG_STATIC, "called, %{public}s", bundleName.c_str());
        if (resultCode != ERR_OK || proxy_ == nullptr) {
            // The proxy is unavailable, remove the connection from the manager so that it does not leak.
            EVENT_LOGW(LOG_TAG_STATIC, "Connect failed, resultCode=%{public}d, drop %{public}zu cached events",
                resultCode, events_.size());
            disconnected_.store(true);
            connectFailed = true;
        } else {
            pendingEvents.swap(events_);
        }
    }
    wptr<StaticSubscriberConnection> wThis = this;
    sptr<StaticSubscriberConnection> sThis = wThis.promote();
    if (sThis == nullptr) {
        return;
    }
    if (connectFailed) {
        AbilityManagerHelper::GetInstance()->RemoveConnection(sThis);
        sThis->Clear();
        return;
    }
    for (auto &event : pendingEvents) {
        NotifyEvent(event);
    }
    if (pendingEvents.empty()) {
        // No event triggered the idle disconnect timer, schedule one here after the connection is established.
        AbilityManagerHelper::GetInstance()->DisconnectServiceAbilityDelay(sThis, "");
    }
}

void StaticSubscriberConnection::NotifyEvent(const CommonEventData &event)
{
    std::lock_guard<ffrt::recursive_mutex> lock(mutex_);
    if (disconnected_.load()) {
        EVENT_LOGW_LIMIT(LOG_TAG_STATIC, "Connection is disconnected, drop event");
        return;
    }
    if (proxy_ == nullptr) {
        events_.push_back(event);
        EVENT_LOGW_LIMIT(LOG_TAG_STATIC, "Cache events");
        return;
    }
    action_.push_back(event.GetWant().GetAction());
    wptr<StaticSubscriberConnection> wThis = this;
    staticNotifyQueue_->submit([event, wThis]() {
        sptr<StaticSubscriberConnection> sThis = wThis.promote();
        if (!sThis) {
            EVENT_LOGE(LOG_TAG_STATIC, "Connection expired, skip Notify");
            return;
        }
        std::lock_guard<ffrt::recursive_mutex> lock(sThis->mutex_);
        if (sThis->proxy_ == nullptr) {
            EVENT_LOGE(LOG_TAG_STATIC, "Proxy is died, skip Notify");
            return;
        }
        // Oneway IPC: the proxy returns as soon as the transaction is queued (it does not wait for a
        // reply), so an unresponsive subscriber can no longer block this notify task nor CES.
        ErrCode ec = sThis->proxy_->OnReceiveEvent(event);
        EVENT_LOGI(LOG_TAG_STATIC, "Notify %{public}s to %{public}s end, code %{public}d",
            event.GetWant().GetAction().c_str(), sThis->connectionKey_.c_str(), ec);
        AbilityManagerHelper::GetInstance()->DisconnectServiceAbilityDelay(sThis, event.GetWant().GetAction());
    });
}

void StaticSubscriberConnection::RemoveEvent(const std::string &action)
{
    std::lock_guard<ffrt::recursive_mutex> lock(mutex_);
    auto it = std::find(action_.begin(), action_.end(), action);
    if (it != action_.end()) {
        action_.erase(it);
    }
}

void StaticSubscriberConnection::InitProxy(const sptr<IRemoteObject> &remoteObject)
{
    if (remoteObject == nullptr) {
        return;
    }
    proxy_ = iface_cast<IStaticSubscriber>(remoteObject);
    if (proxy_ == nullptr) {
        EVENT_LOGE(LOG_TAG_STATIC, "failed to create StaticSubscriberProxy!");
        return;
    }
    wptr<StaticSubscriberConnection> wThis = this;
    deathRecipient_ = new (std::nothrow) RemoteDeathRecipient([wThis] (const wptr<IRemoteObject> &remote) {
        sptr<StaticSubscriberConnection> sThis = wThis.promote();
        if (sThis == nullptr) {
            return;
        }
        AbilityManagerHelper::GetInstance()->RemoveConnection(sThis);
    });
    if (deathRecipient_ == nullptr) {
        EVENT_LOGE(LOG_TAG_STATIC, "Failed to create RemoteDeathRecipient instance");
        return;
    }
    proxy_->AsObject()->AddDeathRecipient(deathRecipient_);
}

void StaticSubscriberConnection::Clear()
{
    std::lock_guard<ffrt::recursive_mutex> lock(mutex_);
    if (proxy_ && deathRecipient_) {
        proxy_->AsObject()->RemoveDeathRecipient(deathRecipient_);
    }
    proxy_ = nullptr;
}

void StaticSubscriberConnection::MarkDisconnected()
{
    std::lock_guard<ffrt::recursive_mutex> lock(mutex_);
    disconnected_.store(true);
}

void StaticSubscriberConnection::OnAbilityDisconnectDone(const AppExecFwk::ElementName &element, int resultCode)
{
    EVENT_LOGI(LOG_TAG_STATIC, "called, resultCode=%{public}d, %{public}s", resultCode, element.GetURI().c_str());
    wptr<StaticSubscriberConnection> wThis = this;
    sptr<StaticSubscriberConnection> sThis = wThis.promote();
    if (sThis == nullptr) {
        return;
    }
    AbilityManagerHelper::GetInstance()->HandleDisconnectDone(sThis);
}
}  // namespace EventFwk
}  // namespace OHOS

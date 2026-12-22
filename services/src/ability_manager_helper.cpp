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

#include "ability_manager_helper.h"

#include "event_log_wrapper.h"
#include "event_trace_wrapper.h"
#include "hitrace_meter_adapter.h"
#include "in_process_call_wrapper.h"
#include "iservice_registry.h"
#include "static_subscriber_connection.h"
#include "system_ability_definition.h"

namespace OHOS {
namespace EventFwk {
namespace {
constexpr int32_t TIME_UNIT_SIZE = 1000;
}

AbilityManagerHelper::AbilityManagerHelper()
{
    ffrt_ = std::make_shared<ffrt::queue>("AbilityManagerHelper");
}

int AbilityManagerHelper::ConnectAbility(
    const Want &want, const CommonEventData &event, const sptr<IRemoteObject> &callerToken, const int32_t &userId)
{
    NOTIFICATION_HITRACE(HITRACE_TAG_NOTIFICATION);
    EVENT_LOGD(LOG_TAG_CES, "enter, target bundle = %{public}s", want.GetBundle().c_str());
    int result = -1;
    ffrt::task_handle handle = ffrt_->submit_h([&]() {
        std::string connectionKey =
            want.GetBundle() + "_" + want.GetElement().GetAbilityName() + "_" + std::to_string(userId);
        sptr<AAFwk::IAbilityManager> abilityMgr = GetAbilityMgrProxy();
        if (abilityMgr == nullptr) {
            EVENT_LOGE(LOG_TAG_CES, "Failed to get system ability manager services ability");
            return;
        }

        sptr<StaticSubscriberConnection> connection = GetOrCreateConnection(connectionKey, event, result);
        if (connection == nullptr) {
            return;
        }
        result = abilityMgr->ConnectAbility(want, connection, callerToken, userId);
        if (result != ERR_OK) {
            EVENT_LOGE(LOG_TAG_CES, "Connect failed, result=%{public}d", result);
            connection->MarkDisconnected();
            {
                std::lock_guard<ffrt::mutex> lock(mutex_);
                auto it = subscriberConnection_.find(connectionKey);
                if (it != subscriberConnection_.end() && it->second == connection) {
                    subscriberConnection_.erase(it);
                }
            }
            connection->Clear();
            return;
        }
        EVENT_LOGD(LOG_TAG_CES, "Connect success");
    });
    ffrt_->wait(handle);
    return result;
}

sptr<StaticSubscriberConnection> AbilityManagerHelper::GetOrCreateConnection(
    const std::string &connectionKey, const CommonEventData &event, int32_t &result)
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    auto it = subscriberConnection_.find(connectionKey);
    if (it != subscriberConnection_.end()) {
        if (!it->second->IsDisconnecting() && !it->second->IsDisconnected()) {
            it->second->NotifyEvent(event);
            EVENT_LOGD(LOG_TAG_CES, "Static cache sends events!");
            result = ERR_OK;
            return nullptr;
        }
        EVENT_LOGW(LOG_TAG_CES, "Existing connection is closing, replace it");
        subscriberConnection_.erase(it);
    }
    sptr<StaticSubscriberConnection> connection =
        new (std::nothrow) StaticSubscriberConnection(event, connectionKey);
    if (connection == nullptr) {
        EVENT_LOGE(LOG_TAG_CES, "failed to create obj!");
        result = -1;
        return nullptr;
    }
    subscriberConnection_[connectionKey] = connection;
    return connection;
}

sptr<AAFwk::IAbilityManager> AbilityManagerHelper::GetAbilityMgrProxy()
{
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (systemAbilityManager == nullptr) {
        EVENT_LOGE(LOG_TAG_CES, "Failed to get system ability mgr.");
        return nullptr;
    }

    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(ABILITY_MGR_SERVICE_ID);
    if (remoteObject == nullptr) {
        EVENT_LOGE(LOG_TAG_CES, "Failed to get ability manager service.");
        return nullptr;
    }

    auto abilityMgr = iface_cast<AAFwk::IAbilityManager>(remoteObject);
    
    return abilityMgr;
}

void AbilityManagerHelper::DisconnectServiceAbilityDelay(
    const sptr<StaticSubscriberConnection> &connection, const std::string &action)
{
    EVENT_LOGD(LOG_TAG_CES, "enter");
    if (connection == nullptr) {
        EVENT_LOGW(LOG_TAG_CES, "connection is nullptr");
        return;
    }
    std::function<void()> task = [connection, action, this]() {
        this->DisconnectAbility(connection, action);
    };
    ffrt_->submit(task, ffrt::task_attr().delay(disconnectDelayTimeMs_ * TIME_UNIT_SIZE));
}

bool AbilityManagerHelper::PrepareDisconnect(
    const sptr<StaticSubscriberConnection> &connection, const std::string &action)
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    auto it = std::find_if(subscriberConnection_.begin(), subscriberConnection_.end(),
        [&connection](const auto &pair) { return pair.second == connection; });
    if (it == subscriberConnection_.end()) {
        EVENT_LOGW(LOG_TAG_CES, "failed to find connection!");
        return false;
    }
    if (connection->IsDisconnecting() || connection->IsDisconnected()) {
        EVENT_LOGD(LOG_TAG_CES, "connection is disconnecting or disconnected!");
        return false;
    }
    connection->RemoveEvent(action);
    if (!connection->IsEmptyAction()) {
        EVENT_LOGD(LOG_TAG_CES, "Event within 15 seconds!");
        return false;
    }
    connection->SetDisconnecting(true);
    return true;
}

void AbilityManagerHelper::EraseConnection(const sptr<StaticSubscriberConnection> &connection)
{
    std::lock_guard<ffrt::mutex> lock(mutex_);
    auto it = std::find_if(subscriberConnection_.begin(), subscriberConnection_.end(),
        [&connection](const auto &pair) { return pair.second == connection; });
    if (it != subscriberConnection_.end()) {
        subscriberConnection_.erase(it);
    }
}

void AbilityManagerHelper::DisconnectAbility(
    const sptr<StaticSubscriberConnection> &connection, const std::string &action)
{
    EVENT_LOGD(LOG_TAG_CES, "enter");
    if (connection == nullptr) {
        EVENT_LOGW(LOG_TAG_CES, "connection is nullptr");
        return;
    }
    if (!PrepareDisconnect(connection, action)) {
        return;
    }

    sptr<AAFwk::IAbilityManager> abilityMgr = GetAbilityMgrProxy();
    int32_t ret = ERR_INVALID_VALUE;
    if (abilityMgr != nullptr) {
        ret = IN_PROCESS_CALL(abilityMgr->DisconnectAbility(connection));
    }
    if (ret != ERR_OK) {
        connection->SetDisconnecting(false);
        if (connection->IsDisconnected()) {
            EVENT_LOGD(LOG_TAG_CES, "Connection already disconnected, skip retry");
            return;
        }
        EVENT_LOGE_LIMIT(LOG_TAG_CES, "DisconnectAbility failed, ret=%{public}d, retry later", ret);
        DisconnectServiceAbilityDelay(connection, "");
        return;
    }

    EraseConnection(connection);
    connection->SetDisconnecting(false);
    connection->Clear();
    EVENT_LOGD(LOG_TAG_CES, "erase connection!");
}

void AbilityManagerHelper::RemoveConnection(const sptr<StaticSubscriberConnection> &connection)
{
    EVENT_LOGD(LOG_TAG_CES, "enter");
    if (connection == nullptr) {
        EVENT_LOGW(LOG_TAG_CES, "connection is nullptr");
        return;
    }
    connection->MarkDisconnected();
    {
        std::lock_guard<ffrt::mutex> lock(mutex_);
        auto it = std::find_if(subscriberConnection_.begin(), subscriberConnection_.end(),
            [&connection](const auto &pair) { return pair.second == connection; });
        if (it == subscriberConnection_.end()) {
            EVENT_LOGW(LOG_TAG_CES, "failed to find connection!");
            return;
        }
        // Detach before binder IPC so that new events cannot reuse the connection being removed.
        subscriberConnection_.erase(it);
        connection->SetDisconnecting(true);
    }

    sptr<AAFwk::IAbilityManager> abilityMgr = GetAbilityMgrProxy();
    int32_t ret = ERR_INVALID_VALUE;
    if (abilityMgr != nullptr) {
        ret = IN_PROCESS_CALL(abilityMgr->DisconnectAbility(connection));
    }
    if (ret != ERR_OK) {
        EVENT_LOGW(LOG_TAG_CES, "DisconnectAbility failed when removing connection, ret=%{public}d", ret);
    }

    connection->SetDisconnecting(false);
    connection->Clear();
    EVENT_LOGD(LOG_TAG_CES, "erase connection!");
}

void AbilityManagerHelper::HandleDisconnectDone(const sptr<StaticSubscriberConnection> &connection)
{
    EVENT_LOGD(LOG_TAG_CES, "enter");
    if (connection == nullptr) {
        EVENT_LOGW(LOG_TAG_CES, "connection is nullptr");
        return;
    }
    connection->MarkDisconnected();
    EraseConnection(connection);
    connection->SetDisconnecting(false);
    connection->Clear();
    EVENT_LOGD(LOG_TAG_CES, "erase connection after disconnect done!");
}
}  // namespace EventFwk
}  // namespace OHOS

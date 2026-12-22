/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#define private public
#define protected public
#include "static_subscriber_connection.h"
#undef private
#undef protected
#include "static_subscriber_stub.h"
#include "ability_manager_helper.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::EventFwk;
using namespace OHOS::AppExecFwk;

class StaticSubscriberConnectionUnitTest : public testing::Test {
public:
    StaticSubscriberConnectionUnitTest() {}

    virtual ~StaticSubscriberConnectionUnitTest() {}

    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp();

    void TearDown();
};

void StaticSubscriberConnectionUnitTest::SetUpTestCase() {}

void StaticSubscriberConnectionUnitTest::TearDownTestCase()
{
    DelayedSingleton<AbilityManagerHelper>::DestroyInstance();
}

void StaticSubscriberConnectionUnitTest::SetUp() {}

void StaticSubscriberConnectionUnitTest::TearDown() {}
bool g_mockOnReceiveEventRet = false;

class MockStaticSubscriber : public StaticSubscriberStub {
public:
    explicit MockStaticSubscriber() {}
    ~MockStaticSubscriber() = default;

    ErrCode OnReceiveEvent(const CommonEventData& data) override
    {
        g_mockOnReceiveEventRet = true;
        return ERR_OK;
    }
};

/*
 * @tc.name: OnAbilityConnectDoneTest_0100
 * @tc.desc: test if StaticSubscriberConnection's OnAbilityConnectDone function executed as expected in normal case.
 * @tc.type: FUNC
 * @tc.require: #I5SJ62
 * 
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, OnAbilityConnectDoneTest_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO)
        << "StaticSubscriberConnectionUnitTest, OnAbilityConnectDoneTest_0100, TestSize.Level1";
    CommonEventData data;
    sptr<StaticSubscriberConnection> conn = new (std::nothrow) StaticSubscriberConnection(data, "");
    ASSERT_NE(nullptr, conn);
    ElementName element;
    sptr<IRemoteObject> mockSubscriber = nullptr;
    int resultCode = 0;
    conn->OnAbilityConnectDone(element, mockSubscriber, resultCode);
    sleep(1);
    conn->OnAbilityDisconnectDone(element, resultCode);
    EXPECT_FALSE(g_mockOnReceiveEventRet);
    g_mockOnReceiveEventRet = false;
}

/*
 * @tc.name: OnAbilityConnectDoneTest_0200
 * @tc.desc: Test OnAbilityConnectDone keeps the cached events when the proxy is invalid, so that iterating
 *           the event cache is never invalidated by a re-cache of the current event.
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, OnAbilityConnectDoneTest_0200, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "OnAbilityConnectDoneTest_0200 start!";
    CommonEventData data;
    sptr<StaticSubscriberConnection> conn = new (std::nothrow) StaticSubscriberConnection(data, "");
    ASSERT_NE(nullptr, conn);
    // The constructor caches one event, cache more events to make the container reallocate on push_back.
    for (int32_t i = 0; i < 8; i++) {
        conn->events_.push_back(data);
    }
    size_t cachedSize = conn->events_.size();
    ASSERT_GT(cachedSize, 1U);

    AppExecFwk::ElementName element;
    sptr<IRemoteObject> nullSubscriber = nullptr;
    conn->OnAbilityConnectDone(element, nullSubscriber, 0);
    sleep(1);
    EXPECT_EQ(conn->events_.size(), cachedSize);
    EXPECT_FALSE(g_mockOnReceiveEventRet);
    g_mockOnReceiveEventRet = false;
    GTEST_LOG_(INFO) << "OnAbilityConnectDoneTest_0200 end!";
}

/*
 * @tc.name: OnAbilityConnectDoneTest_0300
 * @tc.desc: Test OnAbilityConnectDone delivers all cached events and clears the cache when the proxy is valid.
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, OnAbilityConnectDoneTest_0300, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "OnAbilityConnectDoneTest_0300 start!";
    CommonEventData data;
    sptr<StaticSubscriberConnection> conn = new (std::nothrow) StaticSubscriberConnection(data, "");
    ASSERT_NE(nullptr, conn);
    for (int32_t i = 0; i < 8; i++) {
        conn->events_.push_back(data);
    }
    ASSERT_GT(conn->events_.size(), 1U);

    AppExecFwk::ElementName element;
    sptr<IRemoteObject> mockSubscriber = new MockStaticSubscriber();
    conn->OnAbilityConnectDone(element, mockSubscriber, 0);
    // The notify tasks are dispatched asynchronously, wait for them instead of a fixed delay.
    for (int32_t i = 0; i < 30; i++) {
        if (g_mockOnReceiveEventRet) {
            break;
        }
        usleep(100 * 1000);  // 100ms
    }
    EXPECT_TRUE(conn->events_.empty());
    EXPECT_TRUE(g_mockOnReceiveEventRet);
    g_mockOnReceiveEventRet = false;
    GTEST_LOG_(INFO) << "OnAbilityConnectDoneTest_0300 end!";
}

/*
 * @tc.name: OnAbilityDisconnectDoneTest_0100
 * @tc.desc: Test OnAbilityDisconnectDone marks the connection disconnected and clears the proxy.
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, OnAbilityDisconnectDoneTest_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "OnAbilityDisconnectDoneTest_0100 start!";
    CommonEventData data;
    sptr<StaticSubscriberConnection> conn = new (std::nothrow) StaticSubscriberConnection(data, "");
    ASSERT_NE(nullptr, conn);
    sptr<IRemoteObject> mockSubscriber = new MockStaticSubscriber();
    conn->InitProxy(mockSubscriber);
    ASSERT_NE(conn->proxy_, nullptr);

    AppExecFwk::ElementName element;
    conn->OnAbilityDisconnectDone(element, ERR_OK);
    EXPECT_TRUE(conn->IsDisconnected());
    EXPECT_EQ(conn->proxy_, nullptr);
    GTEST_LOG_(INFO) << "OnAbilityDisconnectDoneTest_0100 end!";
}

/*
 * @tc.name: NotifyEvent_0100
 * @tc.desc: Test that NotifyEvent can correctly cache event and action.
 * @tc.type: FUNC
 * @tc.require:
 *
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, NotifyEvent_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "NotifyEvent_0100 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");
    connection.NotifyEvent(data);
    EXPECT_EQ(connection.events_.size(), 2);
    GTEST_LOG_(INFO) << "NotifyEvent_0100 end!";
}

/*
 * @tc.name: NotifyEvent_0200
 * @tc.desc: Test NotifyEvent caches event when proxy_ is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, NotifyEvent_0200, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "NotifyEvent_0200 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");
    connection.proxy_ = nullptr;
    size_t before = connection.events_.size();
    connection.NotifyEvent(data);
    EXPECT_EQ(connection.events_.size(), before + 1);
    GTEST_LOG_(INFO) << "NotifyEvent_0200 end!";
}

/*
 * @tc.name: RemoveEvent_0100
 * @tc.desc: Test that RemoveEvent can correctly remove the specified action from action_.
 * @tc.type: FUNC
 * @tc.require:
 *
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, RemoveEvent_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveEvent_0100 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");
    connection.NotifyEvent(data);
    connection.RemoveEvent(data.GetWant().GetAction());
    EXPECT_TRUE(connection.action_.empty());
    GTEST_LOG_(INFO) << "RemoveEvent_0100 end!";
}

/*
 * @tc.name: RemoveEvent_0200
 * @tc.desc: Test that RemoveEvent removes only the first occurrence of the specified action in action_.
 * @tc.type: FUNC
 * @tc.require:
 *
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, RemoveEvent_0200, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveEvent_0200 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");

    std::string action = data.GetWant().GetAction();
    connection.action_.push_back(action);
    connection.action_.push_back(action);
    connection.action_.push_back(action);
    connection.RemoveEvent(action);
    int count = 0;
    for (const auto& act : connection.action_) {
        if (act == action) {
            ++count;
        }
    }
    EXPECT_EQ(count, 2);
    EXPECT_EQ(connection.action_.size(), 2);
    GTEST_LOG_(INFO) << "RemoveEvent_0200 end!";
}

/*
 * @tc.name: RemoveEvent_0300
 * @tc.desc: Test that RemoveEvent does nothing when the specified action does not exist in action_.
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, RemoveEvent_0300, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "RemoveEvent_0300 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");

    connection.action_.push_back("action1");
    connection.action_.push_back("action2");
    size_t beforeSize = connection.action_.size();

    connection.RemoveEvent("not_exist_action");

    EXPECT_EQ(connection.action_.size(), beforeSize);
    EXPECT_EQ(connection.action_[0], "action1");
    EXPECT_EQ(connection.action_[1], "action2");
    GTEST_LOG_(INFO) << "RemoveEvent_0300 end!";
}

/*
 * @tc.name: IsEmptyAction_0100
 * @tc.desc: Test that IsEmptyAction returns true when events_ is empty and false when not empty.
 * @tc.type: FUNC
 * @tc.require:
 *
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, IsEmptyAction_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "IsEmptyAction_0100 start!";
    CommonEventData data;
    StaticSubscriberConnection connection(data, "");
    connection.action_.clear();
    EXPECT_TRUE(connection.IsEmptyAction());

    connection.action_.push_back(data.GetWant().GetAction());
    EXPECT_FALSE(connection.IsEmptyAction());

    GTEST_LOG_(INFO) << "IsEmptyAction_0100 end!";
}

/*
 * @tc.name: InitProxy_0100
 * @tc.desc: Test InitProxy when proxy_ is nullptr (should create new StaticSubscriberProxy).
 * @tc.type: FUNC
 */
HWTEST_F(StaticSubscriberConnectionUnitTest, InitProxy_0100, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "InitProxy_0100 start!";
    CommonEventData data;
    auto connection = new StaticSubscriberConnection(data, "");

    sptr<IRemoteObject> remoteObject = nullptr;
    connection->InitProxy(remoteObject);
    EXPECT_EQ(connection->proxy_, nullptr);
    GTEST_LOG_(INFO) << "InitProxy_0100 end!";
}

HWTEST_F(StaticSubscriberConnectionUnitTest, InitProxy_0200, Function | MediumTest | Level1)
{
    GTEST_LOG_(INFO) << "InitProxy_0200 start!";
    CommonEventData data;
    auto connection = new StaticSubscriberConnection(data, "");

    sptr<IRemoteObject> mockSubscriber = new MockStaticSubscriber();
    connection->InitProxy(mockSubscriber);
    EXPECT_NE(connection->proxy_, nullptr);
    GTEST_LOG_(INFO) << "InitProxy_0200 end!";
}

HWTEST_F(StaticSubscriberConnectionUnitTest, Clear_0100, Level1)
{
    GTEST_LOG_(INFO) << "Clear_0100 start!";
    CommonEventData data;
    auto connection = new StaticSubscriberConnection(data, "");
    sptr<IRemoteObject> mockSubscriber = new MockStaticSubscriber();
    connection->InitProxy(mockSubscriber);
    connection->Clear();

    EXPECT_EQ(connection->proxy_, nullptr);
    GTEST_LOG_(INFO) << "Clear_0100 end!";
}

HWTEST_F(StaticSubscriberConnectionUnitTest, Clear_0200, Level1)
{
    GTEST_LOG_(INFO) << "Clear_0200 start!";
    CommonEventData data;
    auto connection = new StaticSubscriberConnection(data, "");
    connection->proxy_ = new MockStaticSubscriber();
    connection->Clear();

    EXPECT_EQ(connection->proxy_, nullptr);
    GTEST_LOG_(INFO) << "Clear_0200 end!";
}

HWTEST_F(StaticSubscriberConnectionUnitTest, Clear_0300, Level1)
{
    GTEST_LOG_(INFO) << "Clear_0300 start!";
    CommonEventData data;
    auto connection = new StaticSubscriberConnection(data, "");
    sptr<IRemoteObject> mockSubscriber = new MockStaticSubscriber();
    connection->InitProxy(mockSubscriber);
    connection->proxy_ = nullptr;
    connection->Clear();

    EXPECT_EQ(connection->proxy_, nullptr);
    GTEST_LOG_(INFO) << "Clear_0300 end!";
}
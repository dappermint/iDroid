// SPDX-License-Identifier: GPL-3.0-or-later

// Forward declarations for CoreMediaIO's CMIOExtension Objective-C API exported by
// iPhoneOS 27.2 CoreMediaIO.framework (CoreMediaIO.tbd ships all classes and property
// symbols on arm64e-ios while the iPhoneOS SDK omits the public headers).
#pragma once

#import <CoreMedia/CoreMedia.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NSString *CMIOExtensionProperty;

FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyProviderName;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyProviderManufacturer;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyDeviceModel;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyDeviceIsSuspended;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyDeviceTransportType;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyStreamActiveFormatIndex;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyStreamFrameDuration;
FOUNDATION_EXTERN CMIOExtensionProperty const CMIOExtensionPropertyStreamMaxFrameDuration;

typedef NS_ENUM(NSInteger, CMIOExtensionStreamDirection) {
  CMIOExtensionStreamDirectionSource = 0,
  CMIOExtensionStreamDirectionSink = 1,
};

typedef NS_ENUM(NSInteger, CMIOExtensionStreamClockType) {
  CMIOExtensionStreamClockTypeHostTime = 0,
  CMIOExtensionStreamClockTypeLinkedCoreAudioDeviceUID = 1,
  CMIOExtensionStreamClockTypeCustom = 2,
};

typedef NS_OPTIONS(uint32_t, CMIOExtensionStreamDiscontinuityFlags) {
  CMIOExtensionStreamDiscontinuityFlagNone = 0,
  CMIOExtensionStreamDiscontinuityFlagUnknown = (1u << 0),
  CMIOExtensionStreamDiscontinuityFlagTime = (1u << 1),
  CMIOExtensionStreamDiscontinuityFlagSampleDropped = (1u << 6),
};

@class CMIOExtensionClient;
@class CMIOExtensionDevice;
@class CMIOExtensionStream;

@interface CMIOExtensionPropertyAttributes<ObjectType> : NSObject <NSCopying, NSSecureCoding>
+ (instancetype)propertyAttributesWithMinValue:(nullable ObjectType)minValue
                                      maxValue:(nullable ObjectType)maxValue
                                   validValues:(nullable NSArray<ObjectType> *)validValues
                                      readOnly:(BOOL)readOnly;
@property(class, readonly) CMIOExtensionPropertyAttributes *readOnlyPropertyAttribute;
@end

@interface CMIOExtensionPropertyState<ObjectType> : NSObject <NSCopying, NSSecureCoding>
+ (instancetype)propertyStateWithValue:(nullable ObjectType)value;
+ (instancetype)propertyStateWithValue:(nullable ObjectType)value
                            attributes:(nullable CMIOExtensionPropertyAttributes<ObjectType> *)attributes;
@property(atomic, readonly, copy, nullable) ObjectType value;
@end

@interface CMIOExtensionStreamFormat : NSObject <NSCopying, NSSecureCoding>
+ (instancetype)streamFormatWithFormatDescription:(CMFormatDescriptionRef)formatDescription
                                 maxFrameDuration:(CMTime)maxFrameDuration
                                 minFrameDuration:(CMTime)minFrameDuration
                              validFrameDurations:(nullable NSArray<NSDictionary *> *)validFrameDurations;
@property(atomic, readonly, strong) __attribute__((NSObject)) CMFormatDescriptionRef formatDescription;
@property(atomic, readonly) CMTime minFrameDuration;
@property(atomic, readonly) CMTime maxFrameDuration;
@end

@interface CMIOExtensionClient : NSObject <NSCopying>
@property(atomic, readonly, copy) NSUUID *clientID;
@property(atomic, readonly) pid_t pid;
@end

@interface CMIOExtensionProviderProperties : NSObject
+ (instancetype)providerPropertiesWithDictionary:
    (NSDictionary<CMIOExtensionProperty, CMIOExtensionPropertyState *> *)propertiesDictionary;
@property(atomic, strong, nullable) NSString *name;
@property(atomic, strong, nullable) NSString *manufacturer;
- (void)setPropertyState:(nullable CMIOExtensionPropertyState *)propertyState
             forProperty:(CMIOExtensionProperty)property;
@end

@protocol CMIOExtensionProviderSource <NSObject>
@required
- (BOOL)connectClient:(CMIOExtensionClient *)client error:(NSError *_Nullable *)outError;
- (void)disconnectClient:(CMIOExtensionClient *)client;
@property(atomic, readonly, copy) NSSet<CMIOExtensionProperty> *availableProperties;
- (nullable CMIOExtensionProviderProperties *)providerPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                        error:(NSError *_Nullable *)outError;
- (BOOL)setProviderProperties:(CMIOExtensionProviderProperties *)providerProperties
                        error:(NSError *_Nullable *)outError;
@end

@interface CMIOExtensionProvider : NSObject
+ (void)startServiceWithProvider:(CMIOExtensionProvider *)provider;
+ (instancetype)providerWithSource:(id<CMIOExtensionProviderSource>)source
                       clientQueue:(nullable dispatch_queue_t)clientQueue;
- (BOOL)addDevice:(CMIOExtensionDevice *)device error:(NSError *_Nullable *)outError;
- (BOOL)removeDevice:(CMIOExtensionDevice *)device error:(NSError *_Nullable *)outError;
@end

@interface CMIOExtensionDeviceProperties : NSObject
+ (instancetype)devicePropertiesWithDictionary:
    (NSDictionary<CMIOExtensionProperty, CMIOExtensionPropertyState *> *)propertiesDictionary;
@property(atomic, strong, nullable) NSString *model;
@property(atomic, strong, nullable) NSNumber *suspended;
@property(atomic, strong, nullable) NSNumber *transportType;
- (void)setPropertyState:(nullable CMIOExtensionPropertyState *)propertyState
             forProperty:(CMIOExtensionProperty)property;
@end

@protocol CMIOExtensionDeviceSource <NSObject>
@required
@property(atomic, readonly, copy) NSSet<CMIOExtensionProperty> *availableProperties;
- (nullable CMIOExtensionDeviceProperties *)devicePropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                    error:(NSError *_Nullable *)outError;
- (BOOL)setDeviceProperties:(CMIOExtensionDeviceProperties *)deviceProperties error:(NSError *_Nullable *)outError;
@end

@interface CMIOExtensionDevice : NSObject
+ (instancetype)deviceWithLocalizedName:(NSString *)localizedName
                               deviceID:(NSUUID *)deviceID
                         legacyDeviceID:(nullable NSString *)legacyDeviceID
                                 source:(id<CMIOExtensionDeviceSource>)source;
+ (instancetype)deviceWithLocalizedName:(NSString *)localizedName
                               deviceID:(NSUUID *)deviceID
                                 source:(id<CMIOExtensionDeviceSource>)source;
- (BOOL)addStream:(CMIOExtensionStream *)stream error:(NSError *_Nullable *)outError;
- (BOOL)removeStream:(CMIOExtensionStream *)stream error:(NSError *_Nullable *)outError;
@end

@interface CMIOExtensionStreamProperties : NSObject
+ (instancetype)streamPropertiesWithDictionary:
    (NSDictionary<CMIOExtensionProperty, CMIOExtensionPropertyState *> *)propertiesDictionary;
@property(atomic, strong, nullable) NSNumber *activeFormatIndex;
@property(atomic, strong, nullable) NSDictionary *frameDuration;
@property(atomic, strong, nullable) NSDictionary *maxFrameDuration;
- (void)setPropertyState:(nullable CMIOExtensionPropertyState *)propertyState
             forProperty:(CMIOExtensionProperty)property;
@end

@protocol CMIOExtensionStreamSource <NSObject>
@required
@property(atomic, readonly) NSArray<CMIOExtensionStreamFormat *> *formats;
@property(atomic, readonly, copy) NSSet<CMIOExtensionProperty> *availableProperties;
- (nullable CMIOExtensionStreamProperties *)streamPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties
                                                                    error:(NSError *_Nullable *)outError;
- (BOOL)setStreamProperties:(CMIOExtensionStreamProperties *)streamProperties error:(NSError *_Nullable *)outError;
- (BOOL)authorizedToStartStreamForClient:(CMIOExtensionClient *)client;
- (BOOL)startStreamAndReturnError:(NSError *_Nullable *)outError;
- (BOOL)stopStreamAndReturnError:(NSError *_Nullable *)outError;
@end

@interface CMIOExtensionStream : NSObject
+ (instancetype)streamWithLocalizedName:(NSString *)localizedName
                               streamID:(NSUUID *)streamID
                              direction:(CMIOExtensionStreamDirection)direction
                              clockType:(CMIOExtensionStreamClockType)clockType
                                 source:(id<CMIOExtensionStreamSource>)source;
- (void)sendSampleBuffer:(CMSampleBufferRef)sampleBuffer
           discontinuity:(CMIOExtensionStreamDiscontinuityFlags)discontinuity
   hostTimeInNanoseconds:(uint64_t)hostTimeInNanoseconds;
@end

NS_ASSUME_NONNULL_END

//
//  DOLicenseManager.h
//  Dopamine
//
//  MewIT SaaS License Integration (https://licenses.mewit.vn)
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, DOLicenseCheckResult) {
    DOLicenseCheckResultValid = 0,
    DOLicenseCheckResultNotEnrolled = 1,
    DOLicenseCheckResultOfflineAllowed = 2,
    DOLicenseCheckResultRevoked = 3,
};

@interface DOLicenseManager : NSObject

+ (instancetype)sharedManager;

- (NSString *)deviceIdentifier;
- (NSString *)deterministicLicenseKey;
- (NSString *)shortDisplayCode;
- (NSString *)deviceLabel;
- (BOOL)isRevokedLocally;
- (BOOL)isEnrolledLocally;
- (BOOL)isRemovedAfterRevoke;
- (void)markRemovedAfterRevoke:(BOOL)removed;

- (void)verifyLicenseWithTimeout:(NSTimeInterval)timeout
                      completion:(void (^)(DOLicenseCheckResult result, NSString * _Nullable reason))completion;

- (void)enrollAndActivateWithTimeout:(NSTimeInterval)timeout
                          completion:(void (^)(DOLicenseCheckResult result, NSString * _Nullable reason))completion;

- (DOLicenseCheckResult)enrollAndActivateSyncWithTimeout:(NSTimeInterval)timeout
                                                  reason:(NSString * _Nullable * _Nullable)reasonOut;

@end

NS_ASSUME_NONNULL_END

#import <Foundation/Foundation.h>
#import <objc/message.h>

static id LiQianInvoke(id target, NSString *name, NSError **error) {
    SEL selector = NSSelectorFromString(name);
    if (![target respondsToSelector:selector]) {
        return nil;
    }
    NSMethodSignature *signature = [target methodSignatureForSelector:selector];
    if (signature == nil || signature.numberOfArguments < 3) {
        return nil;
    }
    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
    invocation.selector = selector;
    invocation.target = target;
    NSError *localError = nil;
    [invocation setArgument:&localError atIndex:2];
    [invocation invoke];
    __unsafe_unretained id result = nil;
    if (signature.methodReturnLength > 0) {
        [invocation getReturnValue:&result];
    }
    if (error != NULL) {
        *error = localError;
    }
    return result;
}

NSDictionary *LiQianCopyAnisette(void) {
    NSBundle *bundle = [NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/AuthKit.framework"];
    [bundle load];
    Class controllerClass = NSClassFromString(@"AKAnisetteProvisioningController");
    if (controllerClass == Nil) {
        return nil;
    }
    id controller = [[controllerClass alloc] init];
    NSError *error = nil;
    id data = LiQianInvoke(controller, @"anisetteDataWithError:", &error);
    if (data == nil) {
        Class deviceClass = NSClassFromString(@"AKDevice");
        id device = nil;
        SEL current = NSSelectorFromString(@"currentDevice");
        if ([deviceClass respondsToSelector:current]) {
            device = ((id (*)(id, SEL))objc_msgSend)(deviceClass, current);
        }
        if (device != nil) {
            SEL selector = NSSelectorFromString(@"anisetteDataForDevice:error:");
            if ([controller respondsToSelector:selector]) {
                NSMethodSignature *signature = [controller methodSignatureForSelector:selector];
                NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
                invocation.selector = selector;
                invocation.target = controller;
                [invocation setArgument:&device atIndex:2];
                NSError *deviceError = nil;
                [invocation setArgument:&deviceError atIndex:3];
                [invocation invoke];
                __unsafe_unretained id deviceResult = nil;
                [invocation getReturnValue:&deviceResult];
                data = deviceResult;
            }
        }
    }
    if (data == nil) {
        return nil;
    }

    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    id machine = [data valueForKey:@"machineID"];
    id otp = [data valueForKey:@"oneTimePassword"];
    id routing = [data valueForKey:@"routingInfo"];
    if (machine != nil) result[@"machineID"] = machine;
    if (otp != nil) result[@"oneTimePassword"] = otp;
    if (routing != nil) result[@"routingInfo"] = [routing description];

    Class deviceClass = NSClassFromString(@"AKDevice");
    SEL current = NSSelectorFromString(@"currentDevice");
    if ([deviceClass respondsToSelector:current]) {
        id device = ((id (*)(id, SEL))objc_msgSend)(deviceClass, current);
        id identifier = [device valueForKey:@"uniqueDeviceIdentifier"];
        id info = [device valueForKey:@"serverFriendlyDescription"];
        id serial = [device valueForKey:@"serialNumber"];
        if (identifier != nil) result[@"deviceID"] = identifier;
        if (info != nil) result[@"clientInfo"] = info;
        if (serial != nil) result[@"serial"] = serial;
    }
    return result;
}
